"""Marking a finding FALSE_POSITIVE requires a written justification.

A false positive leaves the score and closes the SLA, so the analyst must
record why; the reason, author and time are stored on the finding.
"""
import uuid

import pytest

from app import app
from core import repository
from core.api_auth import generate_api_key
from core.lifecycle import (
    FALSE_POSITIVE_MIN_JUSTIFICATION,
    FalsePositiveJustificationError,
    require_false_positive_justification,
)
from core.models import Finding, ScanResult, ScanStatus, Severity, Tenant

REASON = "Catch-all 200 page, the file does not exist on the server"


@pytest.fixture
def env():
    repository.init_db()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    tenant_id = f"t-fp-{uuid.uuid4().hex[:6]}"
    repository.create_tenant(Tenant(id=tenant_id, name="FP", slug=f"fp-{uuid.uuid4().hex[:12]}"))
    scan = ScanResult(tenant_id=tenant_id, target_url="https://fp.test", status=ScanStatus.COMPLETED)
    repository.save_scan(scan)
    finding = Finding(scan_id=scan.id, tenant_id=tenant_id, category="exposure", title="Debug log",
                      severity=Severity.HIGH, confidence=0.9, status="OPEN")
    repository.save_finding(finding)
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = "analyst-fp"
        sess["username"] = "analyst-fp"
        sess["role"] = "analyst"
        sess["tenant_id"] = tenant_id
    return {"tenant_id": tenant_id, "finding": finding, "client": client}


def _status(env):
    return repository.get_finding(env["finding"].id, tenant_id=env["tenant_id"]).status


@pytest.mark.parametrize("comment", [None, "", "   ", "x" * (FALSE_POSITIVE_MIN_JUSTIFICATION - 1)])
def test_missing_or_short_justification_is_rejected(comment):
    with pytest.raises(FalsePositiveJustificationError):
        require_false_positive_justification(comment)


def test_repository_refuses_false_positive_without_reason(env):
    with pytest.raises(FalsePositiveJustificationError):
        repository.transition_finding_status(env["finding"].id, "false_positive", "analyst-fp",
                                             tenant_id=env["tenant_id"], comment="  nope  ")
    assert _status(env) == "OPEN"


def test_repository_stores_reason_author_and_time(env):
    f = repository.transition_finding_status(env["finding"].id, "FALSE_POSITIVE", "analyst-fp",
                                             tenant_id=env["tenant_id"], comment=f"  {REASON}  ")
    stored = repository.get_finding(f.id, tenant_id=env["tenant_id"])
    assert stored.status == "FALSE_POSITIVE"
    assert stored.false_positive_reason == REASON
    assert stored.false_positive_by == "analyst-fp"
    assert stored.false_positive_at


def test_leaving_false_positive_clears_the_reason(env):
    repository.transition_finding_status(env["finding"].id, "FALSE_POSITIVE", "analyst-fp",
                                         tenant_id=env["tenant_id"], comment=REASON)
    repository.transition_finding_status(env["finding"].id, "REOPENED", "analyst-fp",
                                         tenant_id=env["tenant_id"], comment="seen again")
    stored = repository.get_finding(env["finding"].id, tenant_id=env["tenant_id"])
    assert stored.status == "REOPENED"
    assert stored.false_positive_reason is None
    assert stored.false_positive_by is None


def test_other_transitions_do_not_need_a_comment(env):
    f = repository.transition_finding_status(env["finding"].id, "ACKNOWLEDGED", "analyst-fp",
                                             tenant_id=env["tenant_id"])
    assert f.status == "ACKNOWLEDGED"


def test_ui_rejects_false_positive_without_reason(env):
    resp = env["client"].post(f"/finding/{env['finding'].id}/status",
                              data={"new_status": "FALSE_POSITIVE", "comment": ""})
    assert resp.status_code == 400
    assert _status(env) == "OPEN"


def test_ui_accepts_false_positive_with_reason_and_shows_it(env):
    resp = env["client"].post(f"/finding/{env['finding'].id}/status",
                              data={"new_status": "FALSE_POSITIVE", "comment": REASON})
    assert resp.status_code == 302
    assert _status(env) == "FALSE_POSITIVE"
    page = env["client"].get(f"/finding/{env['finding'].id}")
    assert page.status_code == 200
    assert REASON.encode() in page.data
    assert b"False positive justification" in page.data


def _api_headers(env):
    key, token = generate_api_key(name="fp", tenant_id=env["tenant_id"], scopes=["findings:write"])
    repository.create_api_key(key)
    return {"Authorization": f"Bearer {token}"}


def test_api_rejects_false_positive_without_reason(env):
    resp = env["client"].post(f"/api/v1/findings/{env['finding'].id}/status",
                              headers=_api_headers(env), json={"status": "FALSE_POSITIVE"})
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "Justification required"
    assert _status(env) == "OPEN"


def test_api_rejects_non_string_comment(env):
    resp = env["client"].post(f"/api/v1/findings/{env['finding'].id}/status",
                              headers=_api_headers(env), json={"status": "FALSE_POSITIVE", "comment": 12345678901})
    assert resp.status_code == 400
    assert _status(env) == "OPEN"


def test_api_accepts_false_positive_with_reason(env):
    resp = env["client"].post(f"/api/v1/findings/{env['finding'].id}/status",
                              headers=_api_headers(env), json={"status": "FALSE_POSITIVE", "comment": REASON})
    assert resp.status_code == 200
    stored = repository.get_finding(env["finding"].id, tenant_id=env["tenant_id"])
    assert stored.status == "FALSE_POSITIVE"
    assert stored.false_positive_reason == REASON
