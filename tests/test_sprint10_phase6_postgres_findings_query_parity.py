"""
SQLite / PostgreSQL parity for the findings queries added with the findings
workspace overhaul: the "urgent" (Critical & High / P1 / KEV) filter, status
exclusion, category and created_after filters, server-side sort, GROUP BY
aggregation (count_findings_by), asset labels, finding titles and the
portfolio risk-accepted / open counts.

The same data set is written to both backends and every query must return the
same answer. Runs in the PostgreSQL CI job (SENTINELWP_SPRINT10_PG_URL); a
local run without that variable and without the lab database is skipped.
"""
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core import repository  # noqa: E402
from core.db.session import get_engine, init_db_schema, reset_engine  # noqa: E402
from core.models import Finding, ScanResult, ScanStatus, Severity, Tenant  # noqa: E402
from tests.postgres_integration import get_sprint10_postgres_url  # noqa: E402


def _pg_available() -> bool:
    if os.environ.get("SENTINELWP_SPRINT10_PG_URL"):
        return True  # CI: never skip silently
    try:
        engine = get_engine(get_sprint10_postgres_url())
        with engine.connect():
            return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _pg_available(), reason="PostgreSQL lab database not reachable")

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)

# (title, severity, status, priority_band, kev, category, created_days_ago, sla_due_in_days, sla_status)
ROWS = [
    ("crit-open", "critical", "OPEN", "P2", False, "vulnerability_intelligence", 1, 3, "ON_TRACK"),
    ("high-open", "high", "IN_PROGRESS", "P3", False, "Exposure", 2, 10, "ON_TRACK"),
    ("medium-p1", "medium", "OPEN", "P1", False, "exposure", 3, 1, "WARNING"),
    ("low-kev", "low", "OPEN", "P4", True, "rest_api", 4, None, "NOT_APPLICABLE"),
    ("medium-plain", "medium", "OPEN", "P3", False, "security_headers", 5, 20, "BREACHED"),
    ("info-plain", "info", "OPEN", "P4", False, "information_disclosure", 6, None, "NOT_APPLICABLE"),
    ("high-remediated", "high", "REMEDIATED", "P2", False, "exposure", 7, 2, "BREACHED"),
    ("low-accepted", "low", "RISK_ACCEPTED", "P4", False, "security_headers", 8, None, "PAUSED"),
    ("crit-fp", "critical", "FALSE_POSITIVE", "P1", True, "vulnerability_intelligence", 9, 5, "ON_TRACK"),
]


def _use_postgres():
    os.environ["DATABASE_URL"] = get_sprint10_postgres_url()
    reset_engine()
    repository.reset_conn()
    repository._allow_operational_sqlite_override = False
    init_db_schema(get_engine(get_sprint10_postgres_url()))


def _use_sqlite():
    os.environ.pop("DATABASE_URL", None)
    reset_engine()
    repository.reset_conn()
    repository.init_db()


def _seed(tenant_id: str):
    repository.save_tenant(Tenant(id=tenant_id, name="Parity", slug=f"par-{tenant_id}", status="active"))
    asset = repository.ensure_asset(f"https://{tenant_id}.example.org", tenant_id=tenant_id,
                                    display_name="Parity Shop")
    scan = ScanResult(id=f"scan-{tenant_id}", tenant_id=tenant_id, asset_id=asset.id,
                      target_url=asset.canonical_url, status=ScanStatus.COMPLETED)
    repository.save_scan(scan)
    ids = {}
    for i, (title, sev, status, band, kev, cat, ago, due, sla) in enumerate(ROWS):
        fid = f"{tenant_id}-f{i}"
        repository.save_finding(Finding(
            id=fid, scan_id=scan.id, tenant_id=tenant_id, asset_id=asset.id, category=cat, title=title,
            severity=Severity(sev), confidence=0.9, status=status, priority_band=band,
            priority_score=float(100 - i * 7), kev=kev, sla_status=sla,
            sla_due_at=(NOW + timedelta(days=due)).isoformat() if due is not None else None,
            created_at=(NOW - timedelta(days=ago)).isoformat(),
            fingerprint=f"fp-{fid}",
        ))
        ids[title] = fid
    return asset, ids


def _observe(tenant_id: str, asset_id: str, ids: dict) -> dict:
    def titles(filters=None, **kw):
        found, total = repository.list_findings(tenant_id, filters=filters, page=1, page_size=50, **kw)
        return [f.title for f in found], total

    out = {
        "urgent": titles({"urgent": True}),
        "urgent_critical": titles({"urgent": True, "severity": "critical"}),
        "exclude": titles({"exclude_statuses": ["REMEDIATED", "FALSE_POSITIVE", "RISK_ACCEPTED"]}),
        "category": titles({"category": "EXPOSURE"}),
        "created_after": titles({"created_after": (NOW - timedelta(days=3, hours=1)).isoformat()}),
        "kev": titles({"kev": True}),
        "page2": [f.title for f in repository.list_findings(tenant_id, page=2, page_size=4)[0]],
        "by_sla": repository.count_findings_by(tenant_id, "sla_status"),
        "by_sev_open": repository.count_findings_by(
            tenant_id, "severity", {"exclude_statuses": ["REMEDIATED", "VERIFIED", "CLOSED", "FALSE_POSITIVE"]}),
        "by_status": repository.count_findings_by(tenant_id, "status"),
        "by_band_urgent": repository.count_findings_by(tenant_id, "priority_band", {"urgent": True}),
        "labels": repository.get_asset_labels(tenant_id, [asset_id, "missing"]),
        "titles": repository.get_finding_titles(tenant_id, [ids["crit-open"], ids["low-kev"], "missing"]),
    }
    for key in ("priority", "severity", "sla", "discovered"):
        for direction in ("asc", "desc"):
            out[f"sort_{key}_{direction}"] = titles(sort=key, direction=direction)
    metrics = repository.get_portfolio_metrics(tenant_id)
    out["portfolio"] = dict(metrics)
    return out


@pytest.fixture
def observations():
    orig = os.environ.get("DATABASE_URL")
    tenant = f"par{uuid.uuid4().hex[:8]}"
    try:
        _use_sqlite()
        asset, ids = _seed(tenant)
        sqlite_obs = _observe(tenant, asset.id, ids)
        _use_postgres()
        asset_pg, ids_pg = _seed(tenant)
        pg_obs = _observe(tenant, asset_pg.id, ids_pg)
        # Asset ids are generated per backend: compare labels by value.
        sqlite_obs["labels"] = sorted(sqlite_obs["labels"].values())
        pg_obs["labels"] = sorted(pg_obs["labels"].values())
        sqlite_obs["titles"] = sorted(sqlite_obs["titles"].values())
        pg_obs["titles"] = sorted(pg_obs["titles"].values())
        yield sqlite_obs, pg_obs
    finally:
        if orig is not None:
            os.environ["DATABASE_URL"] = orig
        else:
            os.environ.pop("DATABASE_URL", None)
        reset_engine()
        repository.reset_conn()


def test_findings_queries_match_between_sqlite_and_postgres(observations):
    sqlite_obs, pg_obs = observations
    mismatches = {k: (sqlite_obs[k], pg_obs.get(k)) for k in sqlite_obs if sqlite_obs[k] != pg_obs.get(k)}
    assert not mismatches, mismatches


def test_expected_semantics(observations):
    obs, _ = observations
    assert set(obs["urgent"][0]) == {"crit-open", "high-open", "medium-p1", "low-kev", "high-remediated", "crit-fp"}
    assert obs["urgent_critical"][0] == ["crit-open", "crit-fp"]
    assert "crit-fp" not in obs["exclude"][0] and obs["exclude"][1] == 6
    assert set(obs["category"][0]) == {"high-open", "medium-p1", "high-remediated"}
    assert set(obs["created_after"][0]) == {"crit-open", "high-open", "medium-p1"}
    assert obs["by_sev_open"] == {"critical": 1, "high": 1, "medium": 2, "low": 2, "info": 1}
    assert obs["portfolio"]["risk_accepted"] == 1
    assert obs["portfolio"]["open_findings"] == 7
    assert obs["portfolio"]["open_critical"] == 1
    closed = {"RESOLVED", "CLOSED", "FALSE_POSITIVE", "VERIFIED", "REMEDIATED"}
    open_scores = [100 - i * 7 for i, row in enumerate(ROWS) if row[2] not in closed]
    assert obs["portfolio"]["avg_priority_score"] == round(sum(open_scores) / len(open_scores), 1)
    # SLA sort: soonest first, no due date last in both directions.
    asc = obs["sort_sla_asc"][0]
    assert asc[0] == "medium-p1" and set(asc[-3:]) == {"low-kev", "info-plain", "low-accepted"}
    desc = obs["sort_sla_desc"][0]
    assert desc[0] == "medium-plain" and set(desc[-3:]) == {"low-kev", "info-plain", "low-accepted"}
    assert obs["sort_severity_desc"][0][:2] == ["crit-open", "crit-fp"]
    assert obs["sort_discovered_desc"][0][0] == "crit-open"
