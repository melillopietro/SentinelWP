"""Regression tests for the findings workspace, frontend architecture, API
hardening and route blueprints (steps A-E).

Every test runs offline against the SQLite test database.
"""
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import app
from core import repository
from core.api_auth import generate_api_key
from core.finding_query import normalize_sort, parse_page_args
from core.models import (
    BusinessUnit, Finding, Remediation, ScanResult, ScanStatus, Severity, Tenant, User,
    UserRole, UserStatus,
)

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def env():
    repository.init_db()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    tenant_id = f"t-fw-{uuid.uuid4().hex[:8]}"
    repository.create_tenant(Tenant(id=tenant_id, name="Findings WS", slug=f"fw-{uuid.uuid4().hex[:12]}"))
    analyst = User(id=f"u-{uuid.uuid4().hex[:8]}", tenant_id=tenant_id, username=f"giulia.{uuid.uuid4().hex[:4]}",
                   password_hash="x", role=UserRole.ANALYST, status=UserStatus.ACTIVE)
    repository.save_user(analyst)
    asset = repository.ensure_asset("https://shop.example.org", tenant_id=tenant_id)
    scan = ScanResult(tenant_id=tenant_id, asset_id=asset.id, target_url=asset.canonical_url,
                      status=ScanStatus.COMPLETED)
    repository.save_scan(scan)
    yield {"tenant_id": tenant_id, "asset": asset, "scan": scan, "analyst": analyst}
    app.config["WTF_CSRF_ENABLED"] = False


def _client(env, role="analyst"):
    c = app.test_client()
    with c.session_transaction() as s:
        s["user_id"] = env["analyst"].id
        s["username"] = env["analyst"].username
        s["role"] = role
        s["tenant_id"] = env["tenant_id"]
    return c


def _finding(env, title, severity="medium", **kw):
    now = datetime.now(timezone.utc)
    fields = dict(
        scan_id=env["scan"].id, tenant_id=env["tenant_id"], asset_id=env["asset"].id,
        category=kw.pop("category", "security_headers"), title=title,
        severity=Severity(severity), confidence=kw.pop("confidence", 0.95),
        status=kw.pop("status", "OPEN"), priority_band=kw.pop("priority_band", "P3"),
        priority_score=kw.pop("priority_score", 10.0), kev=kw.pop("kev", False),
        created_at=kw.pop("created_at", now.isoformat()),
    )
    fields.update(kw)
    f = Finding(**fields)
    repository.save_finding(f)
    return f


def _titles(html: bytes):
    return re.findall(r'<a href="/finding/[^"]+">([^<]+)</a>', html.decode())


# ---------------------------------------------------------------------------
# A.1 filters aligned with FindingStatus
# ---------------------------------------------------------------------------

def test_status_filter_offers_real_finding_statuses(env):
    html = _client(env).get("/findings").data.decode()
    status_select = html[html.index('name="status"'):]
    status_select = status_select[:status_select.index("</select>")]
    values = re.findall(r'<option value="([A-Z_]*)"', status_select)
    assert values == ["", "OPEN", "IN_PROGRESS", "REMEDIATED", "VERIFIED", "CLOSED",
                      "RISK_ACCEPTED", "FALSE_POSITIVE"]
    assert "ACCEPTED\"" not in status_select.replace("RISK_ACCEPTED", "")
    assert "RESOLVED" not in status_select
    sev_select = html[html.index('name="severity"'):]
    sev_select = sev_select[:sev_select.index("</select>")]
    assert '<option value="info"' in sev_select


def test_status_filter_actually_filters_and_ignores_unknown_values(env):
    _finding(env, "Open one")
    _finding(env, "Remediated one", status="REMEDIATED")
    c = _client(env)
    assert _titles(c.get("/findings?status=REMEDIATED").data) == ["Remediated one"]
    # Legacy values that match nothing are ignored instead of emptying the list.
    assert len(_titles(c.get("/findings?status=RESOLVED").data)) == 2


# ---------------------------------------------------------------------------
# A.2 "Critical & High (P1 / KEV)" tab matches its label
# ---------------------------------------------------------------------------

def test_critical_tab_shows_critical_high_p1_and_kev(env):
    _finding(env, "Crit", "critical")
    _finding(env, "High", "high")
    _finding(env, "Medium P1", "medium", priority_band="P1")
    _finding(env, "Low KEV", "low", kev=True)
    _finding(env, "Plain medium", "medium")
    _finding(env, "Plain low", "low")
    titles = set(_titles(_client(env).get("/findings?tab=critical").data))
    assert titles == {"Crit", "High", "Medium P1", "Low KEV"}


def test_dashboard_critical_drilldown_still_narrows_to_critical(env):
    _finding(env, "Crit", "critical")
    _finding(env, "High", "high")
    assert _titles(_client(env).get("/findings?tab=critical&severity=critical").data) == ["Crit"]


# ---------------------------------------------------------------------------
# A.3 / A.4 readable values instead of raw data
# ---------------------------------------------------------------------------

def test_confidence_asset_category_and_sla_are_human_readable(env):
    _finding(env, "Readable", confidence=0.62, category="outdated_plugin", sla_status="ON_TRACK")
    html = _client(env).get("/findings").data.decode()
    assert "62% · MED" in html
    assert "shop.example.org" in html
    assert f"Asset #{env['asset'].id[:8]}" not in html
    assert "Outdated Plugin" in html
    assert "On Track" in html and ">ON_TRACK<" not in html


def test_remediation_and_exception_tabs_resolve_user_names(env):
    f = _finding(env, "Needs fix")
    repository.create_remediation(Remediation(tenant_id=env["tenant_id"], finding_id=f.id, title="Fix",
                                              status="IN_PROGRESS", owner_user_id=env["analyst"].id))
    c = _client(env)
    html = c.get("/findings?tab=remediation").data.decode()
    assert env["analyst"].username in html
    assert env["analyst"].id not in html.replace(f.id, "")
    assert ">Needs fix<" in html  # finding title instead of a truncated UUID


def test_humanize_and_confidence_filters():
    from routes.common import confidence_label, humanize
    assert humanize("ON_TRACK") == "On Track"
    assert humanize("rest_api") == "REST API"
    assert humanize("sla_breach") == "SLA Breach"
    assert humanize(None) == "-"
    assert confidence_label(0.95) == "95% · HIGH"
    assert confidence_label(55) == "55% · MED"
    assert confidence_label(0.1) == "10% · LOW"
    assert confidence_label("n/a") == "-"


# ---------------------------------------------------------------------------
# A.5 pagination
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("query,expected", [
    ({}, (1, 50)),
    ({"page": "abc", "page_size": "xyz"}, (1, 50)),
    ({"page": "0", "page_size": "0"}, (1, 1)),
    ({"page": "-4", "page_size": "-9"}, (1, 1)),
    ({"page": "3", "page_size": "5000"}, (3, 200)),
    ({"page": " 2 ", "page_size": " 25 "}, (2, 25)),
    ({"page": "1e3"}, (1, 50)),
])
def test_parse_page_args(query, expected):
    assert parse_page_args(query) == expected


def test_findings_page_survives_bad_paging_and_keeps_filters_in_links(env):
    for i in range(5):
        _finding(env, f"Header issue {i}", "medium", priority_score=float(i))
    c = _client(env)
    assert c.get("/findings?page=abc&page_size=-1").status_code == 200
    html = c.get("/findings?severity=medium&search=Header&page_size=2").data.decode()
    assert "Page 1 of 3" in html
    nxt = re.search(r'href="([^"]+)" rel="next"', html).group(1).replace("&amp;", "&")
    assert "page=2" in nxt and "severity=medium" in nxt and "search=Header" in nxt and "page_size=2" in nxt
    page2 = c.get(nxt).data.decode()
    assert "Page 2 of 3" in page2 and 'rel="prev"' in page2


def test_page_past_the_end_offers_a_way_back(env):
    _finding(env, "Only one")
    html = _client(env).get("/findings?page=9").data.decode()
    assert "past the end" in html and "Go to the first page" in html


@pytest.mark.parametrize("path", [
    "/api/v1/findings?page=abc&page_size=zz",
    "/api/v1/assets?page=-1&page_size=nope",
    "/vuln-intel/list?page=xyz",
])
def test_other_paginated_routes_reject_garbage_gracefully(env, path):
    assert _client(env).get(path).status_code == 200


def test_asset_lifecycle_api_accepts_garbage_paging(env):
    resp = _client(env).get(f"/api/v1/assets/{env['asset'].id}/lifecycle?page=x&page_size=y")
    assert resp.status_code == 200
    assert resp.get_json()["meta"]["page_size"] == 25


# ---------------------------------------------------------------------------
# C.2 server-side sort and bulk actions
# ---------------------------------------------------------------------------

def test_normalize_sort_whitelists_keys_and_directions():
    assert normalize_sort("severity", "asc") == ("severity", "asc")
    assert normalize_sort("DROP TABLE", "sideways") == ("priority", "desc")
    assert normalize_sort("sla", None) == ("sla", "asc")
    assert normalize_sort("discovered", None) == ("discovered", "desc")


def test_server_side_sort(env):
    now = datetime.now(timezone.utc)
    _finding(env, "Low old", "low", created_at=(now - timedelta(days=3)).isoformat(),
             sla_due_at=(now + timedelta(days=2)).isoformat())
    _finding(env, "Crit mid", "critical", created_at=(now - timedelta(days=2)).isoformat(),
             sla_due_at=(now + timedelta(days=9)).isoformat())
    _finding(env, "Medium new", "medium", created_at=(now - timedelta(days=1)).isoformat())
    c = _client(env)
    assert _titles(c.get("/findings?sort=severity&dir=desc").data) == ["Crit mid", "Medium new", "Low old"]
    assert _titles(c.get("/findings?sort=severity&dir=asc").data) == ["Low old", "Medium new", "Crit mid"]
    assert _titles(c.get("/findings?sort=discovered").data) == ["Medium new", "Crit mid", "Low old"]
    # Soonest due first; findings without an SLA date go last.
    assert _titles(c.get("/findings?sort=sla").data) == ["Low old", "Crit mid", "Medium new"]
    assert c.get("/findings?sort=1;drop&dir=x").status_code == 200


def test_bulk_status_moves_selected_findings(env):
    a = _finding(env, "A")
    b = _finding(env, "B")
    untouched = _finding(env, "C")
    resp = _client(env).post("/findings/bulk-status", data={
        "new_status": "IN_PROGRESS", "finding_ids": [a.id, b.id], "return_to": "/findings?tab=all&severity=medium",
    })
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/findings?tab=all&severity=medium")
    get = lambda f: repository.get_finding(f.id, tenant_id=env["tenant_id"]).status  # noqa: E731
    assert get(a) == "IN_PROGRESS" and get(b) == "IN_PROGRESS" and get(untouched) == "OPEN"


@pytest.mark.parametrize("status", ["FALSE_POSITIVE", "RISK_ACCEPTED", "CLOSED", ""])
def test_bulk_status_refuses_governance_states(env, status):
    f = _finding(env, "A")
    resp = _client(env).post("/findings/bulk-status", data={"new_status": status, "finding_ids": [f.id]})
    assert resp.status_code == 400
    assert repository.get_finding(f.id, tenant_id=env["tenant_id"]).status == "OPEN"


def test_bulk_status_requires_analyst_and_skips_other_tenants(env):
    f = _finding(env, "A")
    assert _client(env, role="viewer").post(
        "/findings/bulk-status", data={"new_status": "IN_PROGRESS", "finding_ids": [f.id]}
    ).status_code == 403
    other = f"t-other-{uuid.uuid4().hex[:6]}"
    repository.create_tenant(Tenant(id=other, name="Other", slug=f"o-{uuid.uuid4().hex[:12]}"))
    other_scan = ScanResult(tenant_id=other, target_url="https://foreign.example.net", status=ScanStatus.COMPLETED)
    repository.save_scan(other_scan)
    foreign = Finding(scan_id=other_scan.id, tenant_id=other, category="x", title="Foreign",
                      severity=Severity.HIGH, status="OPEN")
    repository.save_finding(foreign)
    _client(env).post("/findings/bulk-status", data={"new_status": "IN_PROGRESS", "finding_ids": [foreign.id]})
    assert repository.get_finding(foreign.id, tenant_id=other).status == "OPEN"


@pytest.mark.parametrize("target", ["//evil.example/findings", "https://evil.example/", "/findingsevil", "/admin"])
def test_bulk_status_return_to_cannot_redirect_elsewhere(env, target):
    f = _finding(env, "A")
    resp = _client(env).post("/findings/bulk-status", data={
        "new_status": "IN_PROGRESS", "finding_ids": [f.id], "return_to": target,
    })
    assert resp.headers["Location"] in ("/findings", "http://localhost/findings")


def test_bulk_status_requires_csrf_token_when_enabled(env):
    f = _finding(env, "A")
    app.config["WTF_CSRF_ENABLED"] = True
    c = _client(env)
    assert c.post("/findings/bulk-status", data={"new_status": "IN_PROGRESS", "finding_ids": [f.id]}).status_code == 400
    with c.session_transaction() as s:
        s["_csrf_token"] = "tok-123"
    resp = c.post("/findings/bulk-status", data={
        "new_status": "IN_PROGRESS", "finding_ids": [f.id], "csrf_token": "tok-123",
    })
    assert resp.status_code == 302
    assert repository.get_finding(f.id, tenant_id=env["tenant_id"]).status == "IN_PROGRESS"


def test_findings_page_has_csrf_protected_bulk_form_for_analysts_only(env):
    _finding(env, "A")
    html = _client(env).get("/findings").data.decode()
    assert 'action="/findings/bulk-status"' in html and 'name="csrf_token"' in html
    assert "data-bulk-item" in html
    viewer = _client(env, role="viewer").get("/findings").data.decode()
    assert "bulk-status" not in viewer


# ---------------------------------------------------------------------------
# C.1 global search API
# ---------------------------------------------------------------------------

def test_global_search_returns_display_fields_only(env):
    _finding(env, "WooCommerce SQL injection", "critical", cve_id="CVE-2024-1234", description="secret-ish detail")
    repository.save_business_unit(BusinessUnit(tenant_id=env["tenant_id"], name="Shop Division", code="SHOP"))
    data = _client(env, role="viewer").get("/api/v1/search?q=shop").get_json()["data"]
    assert data["assets"][0]["url"] == f"/asset/{env['asset'].id}"
    assert set(data["assets"][0]) == {"id", "title", "subtitle", "url"}
    assert data["business_units"][0]["title"] == "Shop Division"
    finds = _client(env).get("/api/v1/search?q=CVE-2024").get_json()["data"]["findings"]
    assert finds[0]["title"] == "WooCommerce SQL injection"
    assert "secret-ish" not in str(finds)
    assert set(finds[0]) == {"id", "title", "subtitle", "severity", "url"}


def test_global_search_is_tenant_scoped_and_needs_two_chars(env):
    other = f"t-s-{uuid.uuid4().hex[:6]}"
    repository.create_tenant(Tenant(id=other, name="Other", slug=f"s-{uuid.uuid4().hex[:12]}"))
    repository.ensure_asset("https://othertenant.example.net", tenant_id=other)
    c = _client(env)
    assert c.get("/api/v1/search?q=othertenant").get_json()["meta"]["total"] == 0
    assert c.get("/api/v1/search?q=s").get_json()["meta"]["total"] == 0
    assert app.test_client().get("/api/v1/search?q=shop").status_code == 401


# ---------------------------------------------------------------------------
# D.2 session-authenticated API writes need a CSRF token
# ---------------------------------------------------------------------------

def test_session_api_write_without_csrf_token_is_rejected(env):
    f = _finding(env, "A")
    app.config["WTF_CSRF_ENABLED"] = True
    c = _client(env)
    with c.session_transaction() as s:
        s["_csrf_token"] = "tok-api"
    resp = c.post(f"/api/v1/findings/{f.id}/status", json={"status": "IN_PROGRESS"})
    assert resp.status_code == 403
    assert "CSRF" in resp.get_json()["detail"]
    assert repository.get_finding(f.id, tenant_id=env["tenant_id"]).status == "OPEN"
    ok = c.post(f"/api/v1/findings/{f.id}/status", json={"status": "IN_PROGRESS"},
                headers={"X-CSRFToken": "tok-api"})
    assert ok.status_code == 200
    # Reads stay token-free.
    assert c.get("/api/v1/findings").status_code == 200


def test_api_key_writes_do_not_need_csrf(env):
    f = _finding(env, "A")
    app.config["WTF_CSRF_ENABLED"] = True
    key, token = generate_api_key(name="ci", tenant_id=env["tenant_id"], scopes=["findings:write"])
    repository.create_api_key(key)
    resp = app.test_client().post(f"/api/v1/findings/{f.id}/status", json={"status": "IN_PROGRESS"},
                                  headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# D.1 SQL aggregation
# ---------------------------------------------------------------------------

def test_count_findings_by_matches_python_counting(env):
    _finding(env, "a", "high", sla_status="BREACHED", category="Exposure")
    _finding(env, "b", "high", sla_status="ON_TRACK", category="exposure")
    _finding(env, "c", "low", sla_status="BREACHED", status="REMEDIATED")
    t = env["tenant_id"]
    assert repository.count_findings_by(t, "sla_status") == {"BREACHED": 2, "ON_TRACK": 1}
    assert repository.count_findings_by(t, "severity", {"exclude_statuses": ["REMEDIATED"]}) == {"high": 2}
    assert repository.count_findings_by(t, "category", {"category": "exposure"}) == {"Exposure": 1, "exposure": 1}
    with pytest.raises(ValueError):
        repository.count_findings_by(t, "title; DROP TABLE findings")


def test_sla_tab_counts_come_from_group_by(env):
    for i in range(3):
        _finding(env, f"breach {i}", sla_status="BREACHED")
    _finding(env, "ok", sla_status="ON_TRACK")
    html = _client(env).get("/findings?tab=sla").data.decode()
    assert "3 breached" in html


def test_portfolio_counts_risk_accepted_status(env):
    _finding(env, "accepted", status="RISK_ACCEPTED")
    _finding(env, "open")
    metrics = repository.get_portfolio_metrics(env["tenant_id"])
    assert metrics["risk_accepted"] == 1


def test_asset_labels_and_finding_titles_are_tenant_scoped(env):
    f = _finding(env, "Mine")
    other = f"t-l-{uuid.uuid4().hex[:6]}"
    repository.create_tenant(Tenant(id=other, name="Other", slug=f"l-{uuid.uuid4().hex[:12]}"))
    foreign = repository.ensure_asset("https://foreign.example.net", tenant_id=other)
    labels = repository.get_asset_labels(env["tenant_id"], [env["asset"].id, foreign.id, None, ""])
    assert labels == {env["asset"].id: "shop.example.org"}
    assert repository.get_finding_titles(env["tenant_id"], [f.id, "nope"]) == {f.id: "Mine"}
    assert repository.get_asset_labels(env["tenant_id"], []) == {}


# ---------------------------------------------------------------------------
# B frontend architecture and CSP
# ---------------------------------------------------------------------------

def test_csp_allows_only_first_party_scripts(env):
    csp = _client(env).get("/findings").headers["Content-Security-Policy"]
    script_src = re.search(r"script-src ([^;]+);", csp).group(1)
    assert script_src.strip() == "'self'"
    assert "cdn.jsdelivr.net" not in csp and "unsafe-eval" not in csp
    assert "object-src 'none'" in csp and "base-uri 'self'" in csp


PAGES = ["/", "/?tab=posture", "/findings", "/findings?tab=critical", "/findings?tab=sla",
         "/findings?tab=remediation", "/findings?tab=exceptions", "/assets", "/assets?tab=units",
         "/assets?tab=technologies", "/scans", "/scans?tab=schedules", "/settings",
         "/settings?tab=integrations", "/settings?tab=appearance", "/users", "/audit", "/schedules",
         "/vuln-intel", "/asset/new", "/changelog"]


@pytest.mark.parametrize("path", PAGES)
def test_pages_have_no_inline_script_or_event_handlers(env, path):
    _finding(env, "Anything", "high")
    resp = _client(env, role="admin").get(path, follow_redirects=True)
    assert resp.status_code == 200, path
    html = resp.data.decode()
    for tag in re.findall(r"<script\b[^>]*>", html):
        assert "src=" in tag or 'type="application/json"' in tag, (path, tag)
    handlers = re.findall(r"\son(?:click|change|submit|input|keyup|keydown|load|error|mouseover|mouseout)=", html)
    assert not handlers, (path, handlers)
    assert "javascript:" not in html


def test_static_assets_are_served_with_cache_busting(env):
    c = _client(env)
    html = c.get("/").data.decode()
    for asset in ("css/sentinel.css", "js/app.js", "js/theme.js", "js/dashboard.js", "vendor/chartjs/chart.umd.min.js"):
        assert f"/static/{asset}?v=" in html, asset
        assert c.get(f"/static/{asset}").status_code == 200, asset
    assert "fonts.googleapis.com" not in html and "cdn.jsdelivr.net" not in html


def test_dashboard_widget_customizer_does_not_use_innerhtml():
    js = (ROOT / "static/js/dashboard.js").read_text()
    assert "innerHTML" not in js
    assert "textContent" in js
    app_js = (ROOT / "static/js/app.js").read_text()
    assert "innerHTML" not in app_js


def test_dashboard_data_is_json_not_interpolated_script(env):
    html = _client(env).get("/").data.decode()
    block = re.search(r'<script type="application/json" id="swp-dashboard-data">(.*?)</script>', html, re.S)
    assert block, "dashboard data block missing"
    import json
    data = json.loads(block.group(1))
    assert set(data) >= {"sites", "trend", "urls", "widgetCatalog"}


# ---------------------------------------------------------------------------
# E blueprints keep URLs and endpoint names
# ---------------------------------------------------------------------------

def test_blueprints_keep_legacy_endpoint_names():
    assert {"findings", "admin", "api_v1"} <= set(app.blueprints)
    with app.test_request_context():
        from flask import url_for
        assert url_for("findings_list") == "/findings"
        assert url_for("settings") == "/settings"
        assert url_for("api_v1_findings") == "/api/v1/findings"
        assert url_for("bulk_finding_status") == "/findings/bulk-status"
    assert app.view_functions["findings_list"].__module__ == "routes.findings"
    assert app.view_functions["settings"].__module__ == "routes.admin"
    assert app.view_functions["api_v1_findings"].__module__ == "routes.api_v1"
    assert not [ep for ep in app.view_functions if ep.startswith(("findings.", "admin.", "api_v1."))]
    # API routes stay exempt from the form CSRF check (they enforce their own).
    assert getattr(app.view_functions["api_v1_finding_status"], "_csrf_exempt", False)
