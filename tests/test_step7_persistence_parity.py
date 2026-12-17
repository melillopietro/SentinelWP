"""Step 7 regressions: persistence correctness and SQLite/PostgreSQL parity.

- re-saving a parent row (tenant, asset) no longer cascades deletes to its
  children (INSERT OR REPLACE -> UPSERT);
- the PostgreSQL adapter's user methods and get_scan honour the SQLite
  contract;
- the ORM maps the asset monitoring/posture columns;
- the Excel import stays inside the importing tenant;
- the operational reset keeps the audit log.
"""
import io
import uuid
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from openpyxl import Workbook

from core import repository
from core.models import (
    Finding, ScanAuthorization, ScanResult, ScanStatus, Tenant,
)


def _tenant():
    tid = f"t-s7-{uuid.uuid4().hex[:8]}"
    repository.init_db()
    repository.create_tenant(Tenant(id=tid, name="S7", slug=tid))
    return tid


def _count(table, tenant_id):
    conn = repository._get_conn()
    return conn.execute(f"SELECT COUNT(*) FROM {table} WHERE tenant_id = ?", (tenant_id,)).fetchone()[0]


# ---------------------------------------------------------------------------
# No cascade on re-save
# ---------------------------------------------------------------------------

def test_resaving_tenant_keeps_its_data():
    tid = _tenant()
    repository.ensure_asset("https://s7.test", tid)
    repository.log_audit_event(tenant_id=tid, action="something_happened")
    assert _count("assets", tid) == 1 and _count("audit_events", tid) == 1

    tenant = repository.get_tenant(tid)
    tenant.status = "disabled"
    repository.save_tenant(tenant)

    assert repository.get_tenant(tid).status == "disabled"
    assert _count("assets", tid) == 1
    assert _count("audit_events", tid) == 1


def test_resaving_asset_keeps_its_authorizations():
    tid = _tenant()
    asset = repository.ensure_asset("https://s7-auth.test", tid)
    repository.save_scan_authorization(
        ScanAuthorization(tenant_id=tid, asset_id=asset.id, valid_until="2099-01-01T00:00:00+00:00")
    )
    assert _count("scan_authorizations", tid) == 1

    asset.display_name = "Renamed"
    repository.save_asset(asset)

    assert repository.get_asset(asset.id, tenant_id=tid).display_name == "Renamed"
    assert _count("scan_authorizations", tid) == 1


# ---------------------------------------------------------------------------
# PostgreSQL adapter parity (no database needed: repositories are mocked)
# ---------------------------------------------------------------------------

@contextmanager
def _fake_session_scope():
    yield MagicMock()


def _adapter():
    from core.db.adapter import PostgresqlOperationalAdapter

    return PostgresqlOperationalAdapter.__new__(PostgresqlOperationalAdapter)


def test_pg_user_methods_call_existing_repository_methods():
    adapter = _adapter()
    with patch("core.db.adapter.session_scope", _fake_session_scope), \
         patch("core.db.adapter.UserRepository") as repo_cls:
        repo = repo_cls.return_value
        adapter.update_user("u1", tenant_id="t1", email="a@b.c")
        repo.update_fields.assert_called_with("u1", tenant_id="t1", email="a@b.c")
        adapter.update_user_status("u1", "disabled")
        repo.update_fields.assert_called_with("u1", tenant_id=None, status="disabled")
        adapter.update_user_role("u1", "viewer", tenant_id="t1")
        repo.update_fields.assert_called_with("u1", tenant_id="t1", role="viewer")
        adapter.delete_user("u1", tenant_id="t1")
        repo.delete.assert_called_with("u1", tenant_id="t1")
        adapter.create_user("alice", "hash", role="analyst", tenant_id="t1")
        created = repo.create.call_args.args[0]
        assert (created.username, created.tenant_id) == ("alice", "t1")

    from core.db.repositories.user_repo import UserRepository

    for name in ("update_fields", "delete", "create"):
        assert hasattr(UserRepository, name)


def test_pg_get_scan_includes_findings():
    adapter = _adapter()
    scan = ScanResult(id="scan-pg", tenant_id="t1", target_url="https://pg.test")
    finding = Finding(scan_id="scan-pg", title="x")
    with patch("core.db.adapter.session_scope", _fake_session_scope), \
         patch("core.db.adapter.ScanRepository") as scan_repo, \
         patch("core.db.adapter.FindingRepository") as finding_repo:
        scan_repo.return_value.get_by_id.return_value = scan
        finding_repo.return_value.list_by_scan.return_value = [finding]
        loaded = adapter.get_scan("scan-pg", tenant_id="t1")
    assert loaded.findings == [finding]
    finding_repo.return_value.list_by_scan.assert_called_with("scan-pg", tenant_id="t1")


def test_pg_adapter_implements_every_dispatched_operation():
    import re
    from pathlib import Path

    from core.db.adapter import PostgresqlOperationalAdapter

    source = Path(repository.__file__).read_text()
    dispatched = set(re.findall(r'@adapter_dispatch\("([a-z_]+)"\)', source))
    missing = sorted(n for n in dispatched if not hasattr(PostgresqlOperationalAdapter, n))
    assert missing == []


def test_orm_maps_asset_monitoring_columns():
    from core.db.models import AssetModel
    from core.db.repositories.asset_repo import AssetRepository

    expected = {
        "wp_install_path", "monitoring_enabled", "monitoring_paused_at", "last_scan_id",
        "last_scan_at", "last_scan_status", "last_successful_scan_at",
        "consecutive_scan_failures", "risk_score",
    }
    assert expected <= set(AssetModel.__table__.columns.keys())

    model = AssetModel(id="a1", tenant_id="t1", canonical_url="https://x", hostname="x")
    session = MagicMock()
    session.execute.return_value.scalar_one_or_none.return_value = model
    repo = AssetRepository(session)
    assert repo.update_fields("a1", tenant_id="t1", last_scan_status="completed",
                              consecutive_scan_failures=0, risk_score=12.5, monitoring_enabled=True)
    asset = AssetRepository._asset_to_domain(model)
    assert (asset.last_scan_status, asset.risk_score, asset.monitoring_enabled) == ("completed", 12.5, True)


# ---------------------------------------------------------------------------
# Excel import and reset
# ---------------------------------------------------------------------------

def _workbook(scan_id, finding_title="Imported finding"):
    wb = Workbook()
    ws = wb.active
    ws.title = "Scan History"
    ws.append(["Scan ID", "Target URL", "Status", "Scan Mode"])
    ws.append([scan_id, "https://import.test", "completed", "passive"])
    wf = wb.create_sheet("All Findings Log")
    wf.append(["Scan ID", "Target", "Severity", "Category", "Title"])
    wf.append([scan_id, "https://import.test", "high", "exposure", finding_title])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_excel_import_lands_in_importing_tenant():
    from reports.generator import import_full_db_excel

    tid = _tenant()
    scan_id = f"imp-{uuid.uuid4().hex[:8]}"
    scans, findings = import_full_db_excel(_workbook(scan_id), repository, tenant_id=tid)
    assert (scans, findings) == (1, 1)
    scan = repository.get_scan(scan_id, tenant_id=tid)
    assert scan is not None and scan.tenant_id == tid
    assert [f.tenant_id for f in scan.findings] == [tid]


def test_excel_import_cannot_write_into_another_tenant():
    from reports.generator import import_full_db_excel

    victim, attacker = _tenant(), _tenant()
    scan = ScanResult(tenant_id=victim, target_url="https://victim.test", status=ScanStatus.COMPLETED)
    repository.save_scan(scan)

    scans, findings = import_full_db_excel(_workbook(scan.id, "Injected"), repository, tenant_id=attacker)

    assert (scans, findings) == (0, 0)
    assert repository.get_scan(scan.id, tenant_id=victim).findings == []


def test_operational_reset_keeps_audit_log():
    tid = _tenant()
    repository.log_audit_event(tenant_id=tid, action="before_reset")
    repository.save_scan(ScanResult(tenant_id=tid, target_url="https://reset.test"))

    counts = repository.reset_operational_tables(tenant_id=tid)

    assert counts["scans"] == 1
    assert "audit_events" not in counts
    assert _count("audit_events", tid) == 1
