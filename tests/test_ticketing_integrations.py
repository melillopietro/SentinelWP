"""Real Jira / ServiceNow ticketing: credentials, SSRF policy, adapters, routes and sync."""
import ipaddress
import socket
import uuid
from unittest.mock import patch

import pytest

from app import app
from core import repository
from core.integrations import http as ihttp
from core.integrations import ticketing
from core.integrations.http import IntegrationError, integration_ip_allowed, normalize_base_url
from core.integrations.jira import JiraIntegration
from core.integrations.secrets import IntegrationSecretError, decrypt_secret, encrypt_secret
from core.integrations.servicenow import ServiceNowIntegration
from core.models import Finding, Integration, ScanResult, ScanStatus, Severity, Tenant
from tests.ticketing_fakes import SYS_ID, FakeTicketServer, fake_jira, fake_servicenow

TOKEN = "atl-token-do-not-leak-123"


# --------------------------------------------------------------------- fixtures

@pytest.fixture
def env():
    repository.init_db()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    tenant_id = f"t-tk-{uuid.uuid4().hex[:8]}"
    repository.create_tenant(Tenant(id=tenant_id, name="Ticketing", slug=f"tk-{uuid.uuid4().hex[:12]}"))
    asset = repository.ensure_asset("https://shop.example.org", tenant_id=tenant_id)
    scan = ScanResult(tenant_id=tenant_id, asset_id=asset.id, target_url="https://shop.example.org",
                      status=ScanStatus.COMPLETED)
    repository.save_scan(scan)
    finding = Finding(scan_id=scan.id, tenant_id=tenant_id, asset_id=asset.id, category="vulnerability",
                      title="Outdated plugin {with} [markup]", description="Plugin 1.0 is vulnerable",
                      remediation="Update to 2.0", severity=Severity.HIGH, confidence=0.9,
                      priority_band="P2", cve_id="CVE-2026-0001", status="OPEN")
    repository.save_finding(finding)
    return {"tenant_id": tenant_id, "finding": finding, "asset": asset}


def _client(env, role="admin"):
    c = app.test_client()
    with c.session_transaction() as s:
        s.update(user_id=f"u-{role}", username=f"u-{role}", role=role, tenant_id=env["tenant_id"])
    return c


def _jira(env, **cfg):
    integ = Integration(tenant_id=env["tenant_id"], type="jira", name="AppSec Jira",
                        config_reference={"url": "https://acme.atlassian.net", "project_key": "SEC",
                                          "auth_type": "basic", "username": "bot@acme.io", **cfg})
    integ.secret_reference = encrypt_secret(integ.id, TOKEN)
    repository.create_integration(integ)
    return integ


def _snow(env, **cfg):
    integ = Integration(tenant_id=env["tenant_id"], type="servicenow", name="ServiceNow",
                        config_reference={"url": "https://acme.service-now.com", "table": "incident",
                                          "auth_type": "basic", "username": "svc", **cfg})
    integ.secret_reference = encrypt_secret(integ.id, TOKEN)
    repository.create_integration(integ)
    return integ


@pytest.fixture
def server():
    """Every integration session in the app is replaced by this fake."""
    holder = {"server": fake_jira()}
    with patch.object(ihttp, "create_integration_session", side_effect=lambda: holder["server"]):
        yield holder


# ------------------------------------------------------------------- credentials

def test_secret_roundtrip_and_binding():
    stored = encrypt_secret("integ-a", TOKEN)
    assert TOKEN not in stored and stored.startswith("enc:v1:")
    assert decrypt_secret("integ-a", stored) == TOKEN
    with pytest.raises(IntegrationSecretError):
        decrypt_secret("integ-b", stored)  # copied onto another integration
    with pytest.raises(IntegrationSecretError):
        decrypt_secret("integ-a", "SOME_ENV_VAR_NAME")  # legacy env-var references are not honoured


def test_secret_unreadable_after_key_change(monkeypatch):
    stored = encrypt_secret("integ-a", TOKEN)
    monkeypatch.setenv("WSA_INTEGRATION_KEY", "a-completely-different-key-0123456789")
    with pytest.raises(IntegrationSecretError, match="Enter it again"):
        decrypt_secret("integ-a", stored)


# -------------------------------------------------------------------- SSRF policy

@pytest.mark.parametrize("url", [
    "http://jira.acme.io", "https://user:pw@jira.acme.io", "https://jira.acme.io/?a=1",
    "https://127.0.0.1", "https://169.254.169.254", "https://[::1]", "ftp://jira.acme.io", "",
])
def test_base_url_rejected(url):
    with pytest.raises(IntegrationError):
        normalize_base_url(url)


def test_base_url_normalized():
    assert normalize_base_url(" https://jira.acme.io/jira/ ") == "https://jira.acme.io/jira"


def test_private_addresses_need_opt_in(monkeypatch):
    private, public = ipaddress.ip_address("10.1.2.3"), ipaddress.ip_address("93.184.216.34")
    monkeypatch.delenv("WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK", raising=False)
    assert integration_ip_allowed("jira.acme.io", public)
    assert not integration_ip_allowed("jira.acme.io", private)
    monkeypatch.setenv("WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK", "true")
    assert integration_ip_allowed("jira.acme.io", private)
    for blocked in ("127.0.0.1", "169.254.169.254", "::1", "0.0.0.0", "::ffff:169.254.169.254"):
        assert not integration_ip_allowed("jira.acme.io", ipaddress.ip_address(blocked))


def test_real_session_refuses_host_resolving_to_private_address(monkeypatch, env):
    """End to end through the guarded connection, no fake session."""
    monkeypatch.delenv("WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK", raising=False)
    integ = _jira(env, url="https://jira.rebind.example")
    fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
    with patch("socket.getaddrinfo", return_value=fake_dns):
        with pytest.raises(IntegrationError, match="blocked network address"):
            JiraIntegration(integ).test_connection()


# ---------------------------------------------------------------------- Jira

def test_jira_create_ticket_request(env):
    integ = _jira(env)
    srv = fake_jira(key="SEC-9")
    ref = JiraIntegration(integ, session=srv).create_ticket(env["finding"], target="https://shop.example.org")
    assert (ref.external_ticket_id, ref.external_url, ref.status) == (
        "SEC-9", "https://acme.atlassian.net/browse/SEC-9", "open")
    call = srv.find("POST", r"/rest/api/2/issue")[0]
    fields = call["json"]["fields"]
    assert call["auth"] == (b"bot@acme.io", TOKEN.encode())
    assert call["allow_redirects"] is False
    assert fields["project"] == {"key": "SEC"} and fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"].startswith("[SentinelWP] HIGH: Outdated plugin")
    assert fields["priority"] == {"name": "High"} and fields["labels"] == ["sentinelwp"]
    desc = fields["description"]
    assert "*Target:* https://shop.example.org" in desc and "*CVE:* CVE-2026-0001" in desc
    assert "{noformat}\nPlugin 1.0 is vulnerable\n{noformat}" in desc


def test_jira_retries_without_rejected_priority(env):
    integ = _jira(env)
    srv = fake_jira(key="SEC-10")
    attempts = []

    def create(call):
        attempts.append(call["json"]["fields"])
        if "priority" in call["json"]["fields"]:
            return 400, {"errors": {"priority": "Field 'priority' cannot be set."}}
        return 201, {"key": "SEC-10"}

    srv.on("POST", r"/rest/api/2/issue", handler=create)
    ref = JiraIntegration(integ, session=srv).create_ticket(env["finding"])
    assert ref.external_ticket_id == "SEC-10"
    assert len(attempts) == 2 and "priority" not in attempts[1] and "labels" in attempts[1]


def test_jira_error_messages_are_safe(env):
    integ = _jira(env)
    srv = FakeTicketServer().on("POST", r"/rest/api/2/issue", 401, {"message": TOKEN})
    with pytest.raises(IntegrationError) as exc:
        JiraIntegration(integ, session=srv).create_ticket(env["finding"])
    assert "Authentication failed" in str(exc.value) and TOKEN not in str(exc.value)

    srv = FakeTicketServer().on("POST", r"/rest/api/2/issue", 400,
                                {"errorMessages": ["Issue type is required"], "errors": {}})
    with pytest.raises(IntegrationError, match="Issue type is required"):
        JiraIntegration(integ, session=srv).create_ticket(env["finding"])

    srv = FakeTicketServer().on("POST", r"/rest/api/2/issue", 302, raw=b"")
    with pytest.raises(IntegrationError, match="redirect"):
        JiraIntegration(integ, session=srv).create_ticket(env["finding"])


def test_jira_oversized_response_is_refused(env):
    integ = _jira(env)
    srv = FakeTicketServer().on("GET", r"/rest/api/2/myself", 200, raw=b"x" * (ihttp.MAX_RESPONSE_BYTES + 1))
    with pytest.raises(IntegrationError, match="large"):
        JiraIntegration(integ, session=srv).test_connection()


def test_jira_bearer_auth(env):
    integ = _jira(env, auth_type="bearer", username="")
    srv = fake_jira()
    JiraIntegration(integ, session=srv).test_connection()
    assert srv.calls[0]["headers"]["Authorization"] == f"Bearer {TOKEN}" and srv.calls[0]["auth"] is None


@pytest.mark.parametrize("category,expected", [("new", "open"), ("indeterminate", "in_progress"), ("done", "done")])
def test_jira_sync_status(env, category, expected):
    integ = _jira(env)
    adapter = JiraIntegration(integ, session=fake_jira(key="SEC-5", category=category))
    ref = adapter.create_ticket(env["finding"])
    assert adapter.sync_ticket_status(ref) == expected


def test_jira_close_uses_named_transition(env):
    integ = _jira(env, close_transition="Start Progress")
    srv = fake_jira(key="SEC-6")
    adapter = JiraIntegration(integ, session=srv)
    ref = adapter.create_ticket(env["finding"])
    adapter.close_ticket(ref, reason="Verified fixed")
    assert srv.find("POST", r"/rest/api/2/issue/SEC-6/transitions")[0]["json"] == {"transition": {"id": "11"}}
    assert srv.find("POST", r"/rest/api/2/issue/SEC-6/comment")[0]["json"] == {"body": "Verified fixed"}


def test_jira_issue_key_cannot_alter_the_path(env):
    integ = _jira(env)
    ref = JiraIntegration(integ, session=fake_jira()).create_ticket(env["finding"])
    ref.external_ticket_id = "SEC-1/../../admin"
    with pytest.raises(IntegrationError, match="Invalid Jira issue key"):
        JiraIntegration(integ, session=fake_jira()).sync_ticket_status(ref)


# ------------------------------------------------------------------ ServiceNow

def test_servicenow_create_sync_close(env):
    integ = _snow(env, assignment_group="AppSec")
    srv = fake_servicenow(number="INC0010042", state="2")
    group_id = "f" * 32
    srv.on("GET", r"/api/now/table/sys_user_group", 200, {"result": [{"sys_id": group_id}]})
    adapter = ServiceNowIntegration(integ, session=srv)
    ref = adapter.create_ticket(env["finding"], target="https://shop.example.org")
    lookup, create = srv.calls[0], srv.calls[1]
    assert lookup["params"]["sysparm_query"] == "name=AppSec"
    body = create["json"]
    assert ref.external_ticket_id == "INC0010042"
    assert ref.external_url == f"https://acme.service-now.com/nav_to.do?uri=incident.do%3Fsys_id%3D{SYS_ID}"
    assert (body["urgency"], body["impact"]) == ("2", "1")
    assert body["correlation_id"] == env["finding"].id and body["assignment_group"] == group_id
    # values, not display labels: urgency "2" must not be read as a label
    assert "sysparm_input_display_value" not in create["params"]

    assert adapter.sync_ticket_status(ref) == "in_progress"
    assert srv.calls[-1]["params"]["sysparm_query"] == "number=INC0010042"

    adapter.close_ticket(ref, reason="Fixed")
    patch_call = srv.find("PATCH", rf"/api/now/table/incident/{SYS_ID}")[0]
    assert patch_call["json"] == {"state": "6", "close_notes": "Fixed", "close_code": "Solution provided"}
    assert ref.status == "done"


def test_servicenow_group_errors(env):
    srv = fake_servicenow()
    srv.on("GET", r"/api/now/table/sys_user_group", 200, {"result": []})
    with pytest.raises(IntegrationError, match="not found"):
        ServiceNowIntegration(_snow(env, assignment_group="Nobody"), session=srv).create_ticket(env["finding"])
    with pytest.raises(IntegrationError, match="unsupported"):
        ServiceNowIntegration(_snow(env, assignment_group="x^ORactive=true"), session=srv).create_ticket(env["finding"])
    assert not srv.find("POST", r"/api/now/table/incident")


def test_servicenow_custom_close_code(env):
    srv = fake_servicenow()
    adapter = ServiceNowIntegration(_snow(env, close_code="Solved (Permanently)"), session=srv)
    ref = adapter.create_ticket(env["finding"])
    adapter.close_ticket(ref)
    assert srv.find("PATCH", rf"/api/now/table/incident/{SYS_ID}")[0]["json"]["close_code"] == "Solved (Permanently)"


def test_servicenow_security_incident_states(env):
    integ = _snow(env, table="sn_si_incident")
    adapter = ServiceNowIntegration(integ, session=fake_servicenow(state="3", table="sn_si_incident"))
    ref = adapter.create_ticket(env["finding"])
    assert adapter.sync_ticket_status(ref) == "done"


# -------------------------------------------------------------- configuration

def _form(**overrides):
    base = {"type": "jira", "name": "Jira", "url": "https://acme.atlassian.net", "auth_type": "basic",
            "username": "bot@acme.io", "project_key": "sec", "issue_type": "Task", "secret": TOKEN}
    base.update(overrides)
    return base


def test_build_integration_validates(env):
    integ = ticketing.build_integration(_form(auto_close="1"), tenant_id=env["tenant_id"])
    assert integ.config_reference["project_key"] == "SEC" and integ.config_reference["auto_close"] is True
    assert decrypt_secret(integ.id, integ.secret_reference) == TOKEN and integ.enabled
    for bad in ({"secret": ""}, {"project_key": "1bad"}, {"url": "http://acme.io"}, {"type": "github"},
                {"username": ""}, {"auth_type": "ntlm"}):
        with pytest.raises(IntegrationError):
            ticketing.build_integration(_form(**bad), tenant_id=env["tenant_id"])


def test_edit_keeps_credential_unless_endpoint_changes(env):
    integ = _jira(env)
    kept = ticketing.build_integration(_form(secret="", url="https://acme.atlassian.net", enabled="1"),
                                       tenant_id=env["tenant_id"], existing=integ)
    assert decrypt_secret(kept.id, kept.secret_reference) == TOKEN
    for change in ({"url": "https://evil.example.com"}, {"username": "other@acme.io"}, {"auth_type": "bearer"}):
        with pytest.raises(IntegrationError, match="Enter the token again"):
            ticketing.build_integration(_form(secret="", **change), tenant_id=env["tenant_id"], existing=_jira(env))


# ---------------------------------------------------------------------- routes

def test_admin_creates_integration_from_settings(env):
    c = _client(env)
    resp = c.post("/settings/integrations", data=_form(auto_close="1"))
    assert resp.status_code == 302
    [integ] = ticketing.list_ticketing_integrations(repository, env["tenant_id"])
    assert integ.config_reference["url"] == "https://acme.atlassian.net"
    assert TOKEN not in integ.secret_reference
    page = c.get("/settings?tab=integrations")
    assert page.status_code == 200 and TOKEN.encode() not in page.data
    assert b"Test connection" in page.data and b"Auto-close" in page.data


def test_non_admins_cannot_manage_integrations(env):
    integ = _jira(env)
    c = _client(env, role="analyst")
    assert c.post("/settings/integrations", data=_form()).status_code == 403
    assert c.post(f"/settings/integrations/{integ.id}/delete").status_code == 403
    assert c.post(f"/settings/integrations/{integ.id}/test").status_code == 403


def test_test_connection_route(env, server):
    integ = _jira(env)
    resp = _client(env).post(f"/settings/integrations/{integ.id}/test", follow_redirects=True)
    assert resp.status_code == 200 and b"Connected as SentinelWP Bot" in resp.data


def test_create_ticket_route(env, server):
    integ = _jira(env)
    c = _client(env, role="analyst")
    resp = c.post(f"/finding/{env['finding'].id}/ticket", data={"integration_id": integ.id})
    assert resp.status_code == 302
    [ref] = repository.get_ticket_references_for_finding(env["finding"].id, tenant_id=env["tenant_id"])
    assert ref.external_ticket_id == "SEC-101" and ref.integration_id == integ.id
    # target comes from the asset
    assert "https://shop.example.org" in server["server"].calls[0]["json"]["fields"]["description"]
    # a second click does not open a duplicate
    c.post(f"/finding/{env['finding'].id}/ticket", data={"integration_id": integ.id})
    assert len(repository.get_ticket_references_for_finding(env["finding"].id, tenant_id=env["tenant_id"])) == 1
    page = c.get(f"/finding/{env['finding'].id}")
    assert b"SEC-101" in page.data and b"AppSec Jira" in page.data


def test_create_ticket_failure_stores_nothing(env, server):
    integ = _jira(env)
    server["server"] = FakeTicketServer().on("POST", r"/rest/api/2/issue", 503, {})
    resp = _client(env).post(f"/finding/{env['finding'].id}/ticket", data={"integration_id": integ.id},
                             follow_redirects=True)
    assert resp.status_code == 200 and b"Could not create the AppSec Jira ticket" in resp.data
    assert repository.get_ticket_references_for_finding(env["finding"].id, tenant_id=env["tenant_id"]) == []


def test_create_ticket_without_integration(env):
    resp = _client(env).post(f"/finding/{env['finding'].id}/ticket", data={"integration_type": "jira"})
    assert resp.status_code == 400
    assert repository.list_integrations(env["tenant_id"]) == []  # no placeholder integration is created


def test_other_tenant_integration_is_not_usable(env, server):
    other = f"t-tk-{uuid.uuid4().hex[:8]}"
    repository.create_tenant(Tenant(id=other, name="Other", slug=f"tk-{uuid.uuid4().hex[:12]}"))
    foreign = _jira({"tenant_id": other})
    c = _client(env)
    assert c.post(f"/finding/{env['finding'].id}/ticket", data={"integration_id": foreign.id}).status_code == 404
    assert c.post(f"/settings/integrations/{foreign.id}/test").status_code == 404
    assert c.post(f"/settings/integrations/{foreign.id}/delete").status_code == 404
    assert repository.get_integration(foreign.id, tenant_id=other) is not None


def test_sync_route_auto_closes_resolved_finding(env, server):
    integ = _jira(env, auto_close=True)
    c = _client(env)
    c.post(f"/finding/{env['finding'].id}/ticket", data={"integration_id": integ.id})
    [ref] = repository.get_ticket_references_for_finding(env["finding"].id, tenant_id=env["tenant_id"])
    finding = repository.get_finding(env["finding"].id, tenant_id=env["tenant_id"])
    finding.status = "CLOSED"
    repository.save_finding(finding)
    resp = c.post(f"/finding/{finding.id}/ticket/{ref.id}/sync")
    assert resp.status_code == 302
    assert repository.get_ticket_reference(ref.id, tenant_id=env["tenant_id"]).status == "done"
    assert server["server"].find("POST", r"/rest/api/2/issue/SEC-101/transitions")


def test_sync_tenant_tickets(env, server):
    jira = _jira(env, auto_close=False)
    ref = ticketing.create_ticket(repository, jira, env["finding"])
    server["server"] = fake_jira(key=ref.external_ticket_id, category="indeterminate")
    assert ticketing.sync_tenant_tickets(repository, env["tenant_id"]) == {"synced": 1, "closed": 0, "failed": 0}
    assert repository.get_ticket_reference(ref.id, tenant_id=env["tenant_id"]).status == "in_progress"

    server["server"] = FakeTicketServer()  # every call 404s
    assert ticketing.sync_tenant_tickets(repository, env["tenant_id"])["failed"] == 1

    server["server"] = fake_jira(key=ref.external_ticket_id, category="done")
    ticketing.sync_tenant_tickets(repository, env["tenant_id"])
    server["server"] = FakeTicketServer()
    # done tickets are not polled again
    assert ticketing.sync_tenant_tickets(repository, env["tenant_id"]) == {"synced": 0, "closed": 0, "failed": 0}


def test_disabled_integration_is_not_offered(env, server):
    integ = _jira(env)
    integ.enabled = False
    repository.update_integration(integ)
    resp = _client(env, role="analyst").post(f"/finding/{env['finding'].id}/ticket", data={"integration_id": integ.id})
    assert resp.status_code == 404
    page = _client(env, role="analyst").get(f"/finding/{env['finding'].id}")
    assert b"No Jira or ServiceNow integration is enabled" in page.data


# ------------------------------------------------- review follow-ups (regressions)

def test_integration_policy_ignores_scanner_private_targets_flag(monkeypatch):
    import scanners.base as sbase
    monkeypatch.setattr(sbase, "ALLOW_PRIVATE_TARGETS", True)
    monkeypatch.delenv("WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK", raising=False)
    for internal in ("10.0.0.5", "192.168.1.10", "100.64.1.1", "fec0::1", "fd00::1"):
        assert not integration_ip_allowed("jira.acme.io", ipaddress.ip_address(internal)), internal
    monkeypatch.setenv("WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK", "true")
    for internal in ("10.0.0.5", "100.64.1.1", "fec0::1"):
        assert integration_ip_allowed("jira.acme.io", ipaddress.ip_address(internal)), internal


def test_metadata_blocked_even_for_test_allowlist(monkeypatch):
    monkeypatch.setenv("WSA_TEST_TARGET_ALLOWLIST", "jira.acme.io")
    assert not integration_ip_allowed("jira.acme.io", ipaddress.ip_address("169.254.169.254"))


class _BrokenBody(FakeTicketServer):
    def __init__(self, exc):
        super().__init__()
        self.exc = exc

    def request(self, *args, **kwargs):
        exc = self.exc

        class R:
            status_code = 200

            def iter_content(self, chunk_size=1):
                raise exc
                yield b""

            def close(self):
                pass
        return R()


@pytest.mark.parametrize("exc", [
    __import__("requests").exceptions.ConnectionError("Read timed out."),
    __import__("requests").exceptions.ChunkedEncodingError("broken"),
    __import__("requests").exceptions.ContentDecodingError("bad gzip"),
])
def test_errors_while_reading_body_become_integration_errors(env, exc):
    with pytest.raises(IntegrationError):
        JiraIntegration(_jira(env), session=_BrokenBody(exc)).test_connection()


def test_non_latin1_basic_password_is_sent_as_utf8(env):
    import requests as rq
    integ = _jira(env)
    integ.secret_reference = encrypt_secret(integ.id, "pässwörd-€")
    srv = fake_jira()
    JiraIntegration(integ, session=srv).test_connection()
    auth = srv.calls[0]["auth"]
    prepared = rq.Request("GET", "https://acme.atlassian.net/", auth=auth).prepare()
    assert prepared.headers["Authorization"].startswith("Basic ")


def test_failed_auto_close_keeps_synced_status(env):
    integ = _jira(env, auto_close=True)
    ref = ticketing.create_ticket(repository, integ, env["finding"], session=fake_jira(key="SEC-101"))
    srv = fake_jira(key="SEC-101", category="indeterminate")
    srv.on("GET", r"/rest/api/2/issue/SEC-101/transitions", 200, {"transitions": []})  # no Done transition
    finding = repository.get_finding(env["finding"].id, tenant_id=env["tenant_id"])
    finding.status = "CLOSED"
    with pytest.raises(IntegrationError, match="No Jira transition"):
        ticketing.sync_ticket(repository, ref, integ, finding, session=srv)
    stored = repository.get_ticket_reference(ref.id, tenant_id=env["tenant_id"])
    assert stored.status == "in_progress" and stored.last_sync_at


def test_one_broken_ticket_does_not_stop_the_sync(env, server):
    integ = _jira(env)
    first = ticketing.create_ticket(repository, integ, env["finding"])
    other = Finding(scan_id=env["finding"].scan_id, tenant_id=env["tenant_id"], title="Second", severity=Severity.LOW)
    repository.save_finding(other)
    server["server"] = fake_jira(key="SEC-202")
    second = ticketing.create_ticket(repository, integ, other)
    srv = fake_jira(key="SEC-202", category="done")
    srv.on("GET", r"/rest/api/2/issue/SEC-101", handler=lambda call: (_ for _ in ()).throw(RuntimeError("boom")))
    server["server"] = srv
    result = ticketing.sync_tenant_tickets(repository, env["tenant_id"])
    assert result["failed"] == 1 and result["synced"] == 1
    assert repository.get_ticket_reference(second.id, tenant_id=env["tenant_id"]).status == "done"
    assert repository.get_ticket_reference(first.id, tenant_id=env["tenant_id"]).status == "open"


def test_jira_close_sends_resolution_when_required(env):
    integ = _jira(env, close_resolution="Fixed")
    srv = fake_jira(key="SEC-8")
    bodies = []

    def transition(call):
        bodies.append(call["json"])
        if "fields" not in call["json"]:
            return 400, {"errors": {"resolution": "Resolution is required."}}
        return 204, None

    srv.on("POST", r"/rest/api/2/issue/SEC-8/transitions", handler=transition)
    adapter = JiraIntegration(integ, session=srv)
    ref = adapter.create_ticket(env["finding"])
    assert adapter.close_ticket(ref)
    assert bodies[-1] == {"transition": {"id": "31"}, "fields": {"resolution": {"name": "Fixed"}}}


def _legacy_setup(env):
    """Integration + ticket as the simulated adapters of earlier versions left them."""
    from core.models import TicketReference
    placeholder = Integration(tenant_id=env["tenant_id"], type="jira", name="Primary Jira",
                              config_reference={"url": "https://jira.internal.local", "project_key": "SEC"})
    repository.create_integration(placeholder)
    ref = TicketReference(tenant_id=env["tenant_id"], finding_id=env["finding"].id, integration_id=placeholder.id,
                          external_ticket_id="SEC-48213", external_url="https://jira.internal.local/browse/SEC-48213",
                          status="open")
    repository.create_ticket_reference(ref)
    return placeholder, ref


def test_init_db_marks_simulated_tickets_legacy(env):
    placeholder, ref = _legacy_setup(env)
    real = _jira(env)
    live = ticketing.create_ticket(repository, real, env["finding"], session=fake_jira(key="SEC-9"))
    repository.init_db(force=True)
    assert repository.get_ticket_reference(ref.id, tenant_id=env["tenant_id"]).status == "legacy"
    assert not repository.get_integration(placeholder.id, tenant_id=env["tenant_id"]).enabled
    assert repository.get_ticket_reference(live.id, tenant_id=env["tenant_id"]).status == "open"
    assert repository.get_integration(real.id, tenant_id=env["tenant_id"]).enabled


def test_legacy_tickets_are_never_synced_or_closed(env, server):
    placeholder, ref = _legacy_setup(env)
    repository.init_db(force=True)
    # Even once an admin points the placeholder at a real Jira with a token and auto-close...
    placeholder = repository.get_integration(placeholder.id, tenant_id=env["tenant_id"])
    placeholder.enabled = True
    placeholder.config_reference = {**placeholder.config_reference, "url": "https://acme.atlassian.net",
                                    "auth_type": "bearer", "auto_close": True}
    placeholder.secret_reference = encrypt_secret(placeholder.id, TOKEN)
    repository.update_integration(placeholder)
    finding = repository.get_finding(env["finding"].id, tenant_id=env["tenant_id"])
    finding.status = "CLOSED"
    repository.save_finding(finding)
    assert ticketing.sync_tenant_tickets(repository, env["tenant_id"]) == {"synced": 0, "closed": 0, "failed": 0}
    resp = _client(env).post(f"/finding/{finding.id}/ticket/{ref.id}/sync", follow_redirects=True)
    assert b"simulated integration" in resp.data
    assert server["server"].calls == []  # the real tracker was never contacted
    page = _client(env).get(f"/finding/{finding.id}")
    assert b"Legacy" in page.data


def test_error_redirects_render_a_followable_page(env):
    resp = _client(env).post(f"/finding/{env['finding'].id}/ticket", data={"integration_type": "jira"})
    assert resp.status_code == 400
    assert resp.headers["Location"].endswith(f"/finding/{env['finding'].id}")
    assert b'http-equiv="refresh"' in resp.data and b"Redirecting..." not in resp.data


def test_delete_confirmation_does_not_build_javascript_from_the_name(env):
    integ = _jira(env)
    integ.name = "'+alert(document.domain)+'"
    repository.update_integration(integ)
    page = _client(env).get("/settings?tab=integrations").data
    # The confirmation text lives in data-confirm and is read by static/js/app.js;
    # no inline handler is emitted at all.
    assert b"onsubmit=" not in page
    assert b"confirm('Delete" not in page
    assert b'data-confirm="Delete &#39;+alert(document.domain)+&#39;?' in page
