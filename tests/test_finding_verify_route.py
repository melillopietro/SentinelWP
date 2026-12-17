"""POST /finding/<id>/verify re-scans the finding's own target.

Regressions: the route raised NameError (ScanResult not imported), fell back
to scanning https://example.com when the finding had no asset, moved the
finding to VERIFICATION_PENDING before its checks, and auto-authorized
disabled assets.
"""
import uuid
from unittest.mock import patch

import pytest

import routes.scans as scan_routes
from app import app
from core import repository
from core.models import Finding, ScanResult, ScanStatus, Severity, Tenant


@pytest.fixture
def env():
    repository.init_db()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    tenant_id = f"t-ver-{uuid.uuid4().hex[:6]}"
    repository.create_tenant(Tenant(id=tenant_id, name="Verify", slug=f"ver-{uuid.uuid4().hex[:12]}"))
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = "analyst-ver"
        sess["username"] = "analyst-ver"
        sess["role"] = "analyst"
        sess["tenant_id"] = tenant_id
    return {"tenant_id": tenant_id, "client": client}


def _finding(env, *, asset_id=None, scan_target="https://origin.example.org", status="REMEDIATED"):
    scan = ScanResult(tenant_id=env["tenant_id"], target_url=scan_target, status=ScanStatus.COMPLETED)
    repository.save_scan(scan)
    finding = Finding(scan_id=scan.id, tenant_id=env["tenant_id"], asset_id=asset_id, category="exposure",
                      title="Debug log", severity=Severity.HIGH, confidence=0.9, status=status)
    repository.save_finding(finding)
    return finding


def _status(env, finding):
    return repository.get_finding(finding.id, tenant_id=env["tenant_id"]).status


@pytest.fixture
def dispatch():
    with patch.object(scan_routes, "SCAN_EXECUTION_BACKEND", "local"), \
         patch.object(scan_routes, "_reject_unsafe_scan_target_at_submission", return_value=None), \
         patch.object(scan_routes, "start_async_scan") as started:
        yield started


def test_verify_rescans_the_asset(env, dispatch):
    asset = repository.ensure_asset("https://shop.example.org", tenant_id=env["tenant_id"])
    finding = _finding(env, asset_id=asset.id)
    resp = env["client"].post(f"/finding/{finding.id}/verify")
    assert resp.status_code == 302
    assert dispatch.call_args.args[0] == asset.canonical_url
    assert _status(env, finding) == "VERIFICATION_PENDING"


def test_verify_without_asset_uses_the_source_scan_target(env, dispatch):
    finding = _finding(env, scan_target="https://origin.example.org")
    resp = env["client"].post(f"/finding/{finding.id}/verify")
    assert resp.status_code == 302
    assert dispatch.call_args.args[0] == "https://origin.example.org"
    assert repository.get_asset_by_url(env["tenant_id"], "https://example.com") is None


def test_verify_without_any_target_is_refused(env, dispatch):
    finding = _finding(env)
    with patch.object(repository, "get_scan", return_value=None):
        resp = env["client"].post(f"/finding/{finding.id}/verify")
    assert resp.status_code == 400
    dispatch.assert_not_called()
    assert _status(env, finding) == "REMEDIATED"


def test_blocked_target_leaves_status_unchanged(env):
    finding = _finding(env)
    with patch.object(scan_routes, "_reject_unsafe_scan_target_at_submission", return_value="Target blocked"), \
         patch.object(scan_routes, "start_async_scan") as started:
        resp = env["client"].post(f"/finding/{finding.id}/verify")
    assert resp.status_code == 400
    started.assert_not_called()
    assert _status(env, finding) == "REMEDIATED"


def test_disabled_asset_is_not_auto_authorized(env, dispatch):
    asset = repository.ensure_asset("https://off.example.org", tenant_id=env["tenant_id"])
    repository.update_asset(asset.id, tenant_id=env["tenant_id"], status="disabled")
    finding = _finding(env, asset_id=asset.id)
    resp = env["client"].post(f"/finding/{finding.id}/verify")
    assert resp.status_code == 403
    dispatch.assert_not_called()
    assert repository.list_scan_authorizations(asset_id=asset.id, tenant_id=env["tenant_id"]) == []
    assert _status(env, finding) == "REMEDIATED"
