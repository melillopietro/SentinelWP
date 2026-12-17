"""Regression tests for the follow-up to steps A-E:

- every route lives in a blueprint under routes/ (app.py only builds the app);
- strict CSP: style-src 'self' with no inline style attributes or <style> blocks;
- the executive report export aggregates in SQL instead of loading findings;
- the unused remediation/SLA/risk-acceptance templates are gone.

Every test runs offline against the SQLite test database.
"""
import re
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

from app import CONTENT_SECURITY_POLICY, app, pct
from core import repository
from core.models import (
    Finding, ScanResult, ScanStatus, Severity, Tenant, User, UserRole, UserStatus,
)

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "templates"
UTILITIES_CSS = ROOT / "static" / "css" / "utilities.css"


@pytest.fixture
def env():
    repository.init_db()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    tenant_id = f"t-csp-{uuid.uuid4().hex[:8]}"
    repository.create_tenant(Tenant(id=tenant_id, name="CSP", slug=f"csp-{uuid.uuid4().hex[:12]}"))
    admin = User(id=f"u-{uuid.uuid4().hex[:8]}", tenant_id=tenant_id, username=f"anna.{uuid.uuid4().hex[:4]}",
                 password_hash="x", role=UserRole.ADMIN, status=UserStatus.ACTIVE)
    repository.save_user(admin)
    asset = repository.ensure_asset("https://csp.example.org", tenant_id=tenant_id)
    scan = ScanResult(tenant_id=tenant_id, asset_id=asset.id, target_url=asset.canonical_url,
                      status=ScanStatus.COMPLETED)
    repository.save_scan(scan)
    return {"tenant_id": tenant_id, "asset": asset, "scan": scan, "admin": admin}


def _client(env, role="admin"):
    c = app.test_client()
    with c.session_transaction() as s:
        s["user_id"] = env["admin"].id
        s["username"] = env["admin"].username
        s["role"] = role
        s["tenant_id"] = env["tenant_id"]
    return c


def _finding(env, title, severity="medium", **kw):
    f = Finding(
        scan_id=env["scan"].id, tenant_id=env["tenant_id"], asset_id=env["asset"].id,
        category=kw.pop("category", "security_headers"), title=title, severity=Severity(severity),
        confidence=kw.pop("confidence", 0.9), status=kw.pop("status", "OPEN"),
        priority_band=kw.pop("priority_band", "P3"), priority_score=kw.pop("priority_score", 10.0),
        kev=kw.pop("kev", False), **kw,
    )
    repository.save_finding(f)
    return f


# ---------------------------------------------------------------------------
# Route blueprints
# ---------------------------------------------------------------------------

APP_LEVEL_ENDPOINTS = {"static", "app_favicon"}


def test_every_route_but_static_and_favicon_lives_in_a_blueprint():
    outside = sorted(
        ep for ep, view in app.view_functions.items()
        if ep not in APP_LEVEL_ENDPOINTS and not view.__module__.startswith("routes.")
    )
    assert outside == []
    source = (ROOT / "app.py").read_text()
    assert source.count("@app.route(") == 1  # /favicon.ico


@pytest.mark.parametrize("endpoint, module", [
    ("login", "routes.auth"), ("logout", "routes.auth"), ("setup", "routes.auth"),
    ("oidc_callback", "routes.auth"), ("new_scan", "routes.scans"), ("api_scan", "routes.scans"),
    ("retry_scan_job", "routes.scans"), ("create_schedule", "routes.scans"),
    ("verify_finding", "routes.scans"), ("api_v1_create_scan", "routes.scans"),
    ("assets", "routes.assets"), ("dashboard", "routes.dashboards"),
    ("executive_report_export", "routes.dashboards"), ("health", "routes.ops"), ("ready", "routes.ops"),
    ("metrics", "routes.ops"), ("offboard_tenant", "routes.tenancy"),
])
def test_endpoint_names_are_unchanged_and_owned_by_their_blueprint(endpoint, module):
    assert app.view_functions[endpoint].__module__ == module


def test_scan_dispatch_hooks_have_a_single_patch_point(env):
    """Every scan-submitting route reads the dispatch hooks from routes.scans."""
    c = _client(env, role="analyst")
    finding = _finding(env, "Re-scan me", "high")
    with patch("routes.scans.SCAN_EXECUTION_BACKEND", "local"), \
         patch("routes.scans._reject_unsafe_scan_target_at_submission", return_value=None), \
         patch("routes.scans.start_async_scan") as started:
        c.post("/scan/new", data={"target_url": "https://csp.example.org", "scan_mode": "passive"})
        c.post(f"/finding/{finding.id}/verify")
    assert started.call_count == 2


def test_url_map_is_complete():
    rules = {r.rule for r in app.url_map.iter_rules()}
    for rule in ("/", "/login", "/logout", "/setup", "/scan/new", "/scans", "/scan/<scan_id>", "/assets",
                 "/asset/<asset_id>", "/findings", "/settings", "/health", "/ready", "/metrics",
                 "/reports/executive/export", "/api/v1/scans", "/api/v1/findings",
                 "/tenants/<tenant_id>/offboard", "/favicon.ico"):
        assert rule in rules, rule
    assert len(rules) >= 115


# ---------------------------------------------------------------------------
# Strict CSP for styles
# ---------------------------------------------------------------------------

def test_csp_style_src_is_self_only(env):
    assert "style-src 'self';" in CONTENT_SECURITY_POLICY
    assert "unsafe-inline" not in CONTENT_SECURITY_POLICY
    resp = _client(env).get("/")
    assert "unsafe-inline" not in resp.headers["Content-Security-Policy"]


def test_templates_have_no_inline_styles():
    offenders = []
    for path in sorted(TEMPLATES.glob("*.html")):
        text = path.read_text()
        if re.search(r"\sstyle\s*=", text) or re.search(r"%\}style\s*=", text) or "<style" in text:
            offenders.append(path.name)
    assert offenders == []


def test_every_generated_class_used_by_templates_is_defined():
    css = UTILITIES_CSS.read_text()
    defined = set(re.findall(r"\.(s-[0-9a-f]{7})[.{]", css))
    used = set()
    for path in TEMPLATES.glob("*.html"):
        used |= set(re.findall(r"\b(s-[0-9a-f]{7})\b", path.read_text()))
    assert used, "templates should use the generated utility classes"
    assert used - defined == set()
    for n in (0, 37, 100):
        assert f".w-pct-{n}.w-pct-{n}.w-pct-{n}{{width:{n}%}}" in css


def test_utilities_css_loads_before_the_main_stylesheet(env):
    html = _client(env).get("/").data.decode()
    assert html.index("css/utilities.css") < html.index("css/sentinel.css")


def test_runtime_toggled_properties_are_not_important():
    """JS sets display/visibility/width/cursor through el.style: those must
    stay overridable, so they are never declared !important."""
    css = UTILITIES_CSS.read_text()
    for prop in ("display", "visibility", "width", "cursor", "transition"):
        assert not re.search(rf"[{{;]{prop}:[^;}}]*!important", css), prop


@pytest.mark.parametrize("value, expected", [
    (0, 0), (37.4, 37), (37.6, 38), (100, 100), (150, 100), (-5, 0), (None, 0), ("", 0),
    ("42.2", 42), ("n/a", 0), (float("nan"), 0),
])
def test_pct_filter_clamps_to_whole_percentages(value, expected):
    assert pct(value) == expected


def _crawl_paths(env):
    a = env["asset"].id
    f = _finding(env, "Crawled finding", "critical", priority_band="P1", kev=True, cvss_score=9.8)
    paths = [
        "/", "/?tab=portfolio", "/?tab=reports", "/findings", "/findings?tab=critical", "/findings?tab=sla",
        "/findings?tab=remediation", "/findings?tab=exceptions", "/assets", "/assets?tab=units",
        "/assets?tab=technologies", "/assets?tab=quality", "/asset/new", f"/asset/{a}", f"/asset/{a}/edit",
        f"/asset/{a}?tab=vulns", f"/asset/{a}?tab=scans", f"/asset/{a}?tab=monitoring", f"/asset/{a}?tab=tech",
        f"/asset/{a}?tab=reports", "/scans", "/scans?tab=schedules", "/scan/new", "/scan/batch",
        f"/scan/{env['scan'].id}", f"/finding/{f.id}", "/settings", "/settings?tab=users",
        "/settings?tab=requests", "/settings?tab=api", "/settings?tab=integrations", "/settings?tab=audit",
        "/settings?tab=database", "/vuln-intel", "/vuln-intel/list", "/reports/executive", "/changelog",
    ]
    return paths


def test_rendered_pages_carry_no_inline_style_or_script(env):
    c = _client(env)
    checked = 0
    for path in _crawl_paths(env):
        resp = c.get(path)
        if resp.status_code != 200 or not resp.mimetype == "text/html":
            continue
        html = resp.data.decode()
        assert not re.search(r"<[a-zA-Z][^>]*\sstyle\s*=", html), path
        assert "<style" not in html, path
        assert not re.search(r"<[a-zA-Z][^>]*\son[a-z]+\s*=", html), path
        checked += 1
    assert checked >= 30


def test_logged_out_pages_carry_no_inline_style(env):
    c = app.test_client()
    for path in ("/login", "/forgot-password", "/request-access"):
        resp = c.get(path)
        assert resp.status_code == 200, path
        html = resp.data.decode()
        assert not re.search(r"<[a-zA-Z][^>]*\sstyle\s*=", html), path
        assert "<style" not in html, path


def test_coverage_bars_use_clamped_width_classes(env):
    _finding(env, "Bar finding", "high")
    html = _client(env).get("/").data.decode()
    widths = re.findall(r"\bw-pct-(\d+)\b", html)
    assert widths and all(0 <= int(w) <= 100 for w in widths)


def test_dashboard_overview_only_styles_are_scoped_to_the_overview(env):
    c = _client(env)
    assert "page-dashboard" in c.get("/").data.decode()
    assert "page-dashboard" not in c.get("/?tab=portfolio").data.decode()
    assert "page-dashboard" not in c.get("/?tab=reports").data.decode()
    css = (ROOT / "static" / "css" / "sentinel.css").read_text()
    assert ".page-dashboard .workspace-header { flex-direction:column;" in css


def test_row_toggles_read_the_computed_display():
    js = (ROOT / "static" / "js" / "app.js").read_text()
    assert "style.display === 'none'" not in js
    assert "getComputedStyle(row).display" in js


def test_readonly_target_field_keeps_its_base_style(env):
    html = _client(env).get(f"/asset/{env['asset'].id}/edit").data.decode()
    tag = re.search(r'<input[^>]*name="target_url"[^>]*>', html).group(0)
    assert "readonly" in tag
    assert len(re.findall(r'\sclass="', tag)) == 1
    assert len(re.findall(r"\bs-[0-9a-f]{7}\b", tag)) == 2


# ---------------------------------------------------------------------------
# Executive report export aggregates in SQL
# ---------------------------------------------------------------------------

def test_executive_export_loads_only_top_open_findings(env):
    calls = []
    real = repository.list_findings

    def spy(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)

    with patch("core.repository.list_findings", side_effect=spy):
        resp = _client(env).get("/reports/executive/export?format=html")
    assert resp.status_code == 200
    assert len(calls) == 1
    kw = calls[0]
    assert kw["page_size"] == 50
    assert kw["sort"] == "priority" and kw["direction"] == "desc"
    assert "CLOSED" in kw["filters"]["exclude_statuses"]


def test_executive_html_export_counts_come_from_sql_not_the_listed_rows(env):
    for i in range(55):
        _finding(env, f"Open {i}", "high", priority_band="P1" if i < 7 else "P3",
                 priority_score=float(i), kev=(i % 11 == 0))
    _finding(env, "Closed one", "critical", status="CLOSED", priority_band="P1", priority_score=99.0)
    html = _client(env).get("/reports/executive/export?format=html").data.decode()
    num = dict((label, int(n)) for n, label in re.findall(
        r'<div class="card-num">([\d.]+)</div><div class="card-lbl">([^<]+)</div>', html) if "." not in n)
    assert num["Total Open Findings"] == 55
    assert num["P1 Critical Exposures"] == 7
    assert num["CISA KEV Actively Exploited"] == 5  # i = 0, 11, 22, 33, 44
    assert "Avg Priority Score</div>" in html and ">27.0<" in html  # mean of 0..54
    assert html.count("<tr>") - 1 == 50  # header row + top 50
    assert "Closed one" not in html
    # Highest priority first.
    assert html.index("Open 54") < html.index("Open 10")


def test_executive_pdf_export_still_works(env):
    _finding(env, "PDF finding", "critical", priority_band="P1", priority_score=90.0)
    resp = _client(env).get("/reports/executive/export?format=pdf")
    assert resp.status_code in (200, 302)
    if resp.status_code == 200:
        assert resp.mimetype == "application/pdf"
        assert resp.data.startswith(b"%PDF")


def test_portfolio_metrics_include_average_priority_score(env):
    _finding(env, "A", priority_score=10.0)
    _finding(env, "B", priority_score=30.0)
    _finding(env, "C", priority_score=99.0, status="REMEDIATED")
    metrics = repository.get_portfolio_metrics(env["tenant_id"])
    assert metrics["avg_priority_score"] == 20.0
    assert metrics["open_findings"] == 2


def test_generator_keeps_legacy_counting_without_summary():
    from reports.generator import generate_executive_exposure_report

    class F:
        def __init__(self, status, band, kev, score):
            self.status, self.priority_band, self.kev, self.priority_score = status, band, kev, score
            self.title, self.cve_id = "t", ""

    html = generate_executive_exposure_report(
        "t1", [F("OPEN", "P1", True, 10.0), F("OPEN", "P2", False, 20.0), F("RESOLVED", "P1", True, 90.0)])
    assert '<div class="card-num">2</div><div class="card-lbl">Total Open Findings' in html
    assert '<div class="card-num">15.0</div>' in html


# ---------------------------------------------------------------------------
# Dead templates
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["remediation.html", "risk_acceptances.html", "sla.html"])
def test_unused_workspace_templates_are_removed(name):
    assert not (TEMPLATES / name).exists()
    for path in list((ROOT / "routes").glob("*.py")) + [ROOT / "app.py"]:
        assert name not in path.read_text(), path


@pytest.mark.parametrize("path, tab", [
    ("/remediation", "remediation"), ("/sla", "sla"), ("/risk-acceptances", "exceptions"),
])
def test_legacy_workspace_urls_redirect_to_findings_tabs(env, path, tab):
    resp = _client(env).get(path)
    assert resp.status_code in (301, 302)
    assert f"tab={tab}" in resp.headers["Location"]


def test_dashboard_severity_and_category_panels_are_html(env):
    """Exposure by Severity / Top Risk Categories: HTML bars, informational findings excluded."""
    for title, sev, cat in [("A", "high", "plugins"), ("B", "low", "plugins"), ("C", "medium", "headers"),
                            ("D", "info", "information_disclosure"), ("E", "info", "information_disclosure"),
                            ("F", "info", "information_disclosure")]:
        _finding(env, f"Finding {title}", severity=sev, category=cat)
    from routes.dashboards import _top_risk_categories
    from core.finding_query import CLOSED_STATUSES
    rows = _top_risk_categories(env["tenant_id"], {"exclude_statuses": CLOSED_STATUSES})
    assert [r["slug"] for r in rows] == ["plugins", "headers"]  # info-only class left out
    assert rows[0]["count"] == 2 and rows[0]["pct"] == 100 and rows[1]["pct"] == 50
    assert [s["severity"] for s in rows[0]["segments"]] == ["high", "low"]
    html = _client(env).get("/").get_data(as_text=True)
    assert "viz-cats" in html and "viz-rows" in html
    assert "severityDonutChart" not in html and "topCategoriesChart" not in html
    assert 'style="' not in html.split('data-widget-id="severity_donut"')[1].split("<!-- Optional")[0]
