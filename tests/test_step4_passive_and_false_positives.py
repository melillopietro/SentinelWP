"""Step 4 regressions: passive-mode compliance and scanner false positives.

- passive scans only fetch the homepage (no wp-json, wp-login, feed, readme,
  style.css or attack-string probes);
- exposure, headers, core-security and enumeration findings need real
  evidence (no catch-all pages, display names, JSON 200s ...);
- subdirectory installs: WordPress-path scanners start from the detected root;
- theme CVEs are matched against theme records;
- an outdated, untracked WordPress branch still gets an update finding.
"""
from unittest.mock import patch

import pytest

from core.models import Finding, Severity


class FakeResp:
    def __init__(self, status=200, text="", headers=None, url="", json_data=None):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = headers or {}
        self.url = url
        self.cookies = []
        self._json = json_data

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


class Router:
    """Serve canned responses by URL substring and record every request."""

    def __init__(self, routes=None, default=None):
        self.routes = routes or {}
        self.default = default
        self.requests = []

    def __call__(self, url, **kwargs):
        self.requests.append(url)
        for needle, resp in self.routes.items():
            if needle in url:
                return resp
        return self.default

    def paths(self):
        return " ".join(self.requests)


def _wire(scanner, router):
    scanner._get = router
    scanner._head = router
    scanner._post = router
    return scanner


HOME = FakeResp(
    200,
    '<html><head><meta name="generator" content="WordPress 6.4.2" />'
    '<link rel="stylesheet" href="https://site.test/wp-content/themes/astra/style.css?ver=4.1.0">'
    '</head><body class="home"><img src="/wp-content/uploads/a.png"></body></html>',
    url="https://site.test/",
)


# ---------------------------------------------------------------------------
# Passive contract
# ---------------------------------------------------------------------------

def test_wp_detector_passive_only_fetches_homepage():
    from scanners.wp_detector import WordPressDetector

    router = Router({"site.test": HOME})
    _wire(WordPressDetector("https://site.test"), router).scan()
    joined = router.paths()
    for path in ("/wp-json/", "/wp-login.php", "/feed/", "/readme.html"):
        assert path not in joined, f"passive detector requested {path}"


def test_waf_passive_does_not_send_attack_string():
    from scanners.waf_scanner import WAFScanner

    router = Router({"site.test": HOME})
    scanner = _wire(WAFScanner("https://site.test"), router)
    scanner.scan()
    assert "<script>" not in router.paths()
    no_waf = next(f for f in scanner.findings if f.title == "No WAF Detected")
    assert no_waf.confidence <= 0.4


def test_waf_challenge_homepage_is_not_reported_as_no_waf():
    from scanners.waf_scanner import WAFScanner

    challenge = FakeResp(403, "<html>Attention Required! checking your browser</html>")
    scanner = _wire(WAFScanner("https://site.test"), Router(default=challenge))
    scanner.scan()
    titles = [f.title for f in scanner.findings]
    assert "No WAF Detected" not in titles
    assert any(t.startswith("WAF Detected") for t in titles)


def test_cookie_scanner_passive_skips_login_page():
    from scanners.cookie_scanner import CookieSecurityScanner

    router = Router({"site.test": HOME})
    _wire(CookieSecurityScanner("https://site.test"), router).scan()
    assert "/wp-login.php" not in router.paths()


def test_theme_scanner_passive_uses_ver_query_without_style_css():
    from scanners.theme_scanner import ThemeScanner

    router = Router({"site.test": HOME})
    scanner = _wire(ThemeScanner("https://site.test"), router)
    scanner.scan()
    assert router.requests == ["https://site.test"]
    theme = next(f for f in scanner.findings if f.raw_data.get("theme") == "astra")
    assert theme.raw_data["slug"] == "astra"
    assert theme.raw_data["version"] == "4.1.0"
    assert theme.raw_data["version_confidence"] == "low"
    assert theme.raw_data["method"] == "passive"


# ---------------------------------------------------------------------------
# Exposure scanner
# ---------------------------------------------------------------------------

def _exposure(router):
    from scanners.exposure_scanner import ExposureScanner

    return _wire(ExposureScanner("https://site.test"), router)


def test_wp_admin_login_form_is_low_not_dashboard():
    login = FakeResp(200, '<form name="loginform" id="loginform"><input name="log"><input name="pwd"></form>')
    scanner = _exposure(Router(default=login))
    scanner._check_wp_admin()
    assert [f.severity for f in scanner.findings] == [Severity.LOW]


def test_wp_admin_catch_all_200_is_not_reported():
    page = FakeResp(200, "<html><body><h1>Welcome to our shop</h1>" + "x" * 2000 + "</body></html>")
    scanner = _exposure(Router(default=page))
    scanner._check_wp_admin()
    assert not any(f.severity == Severity.HIGH for f in scanner.findings)


def test_debug_log_json_catch_all_is_not_reported():
    body = '{"error": "PHP Fatal error: nope", "code": 404}'
    resp = FakeResp(200, body, headers={"Content-Type": "application/json"})
    scanner = _exposure(Router(default=resp))
    scanner._check_debug_log()
    assert scanner.findings == []


def test_debug_log_with_real_entries_is_reported():
    body = "[13-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined variable $x in /var/www/wp-content/plugins/a.php on line 3\n"
    resp = FakeResp(200, body, headers={"Content-Type": "text/plain"})
    scanner = _exposure(Router(default=resp))
    scanner._check_debug_log()
    assert [f.title for f in scanner.findings] == ["Debug Log Publicly Accessible"]


def test_readme_without_core_marker_is_not_reported():
    page = FakeResp(200, "<html><body>Our site runs on WordPress. Version 1.2 of our app.</body></html>")
    scanner = _exposure(Router(default=page))
    scanner._check_readme_license()
    assert scanner.findings == []


def test_stock_readme_is_reported():
    page = FakeResp(
        200,
        '<html><body><h1 id="logo">WordPress</h1> Semantic Personal Publishing Platform</body></html>',
    )
    scanner = _exposure(Router({"readme.html": page}, default=FakeResp(404)))
    scanner._check_readme_license()
    assert [f.title for f in scanner.findings] == ["WordPress readme.html Accessible"]


# ---------------------------------------------------------------------------
# Headers scanner
# ---------------------------------------------------------------------------

def _headers_scan(resp):
    from scanners.headers_scanner import HeadersScanner

    scanner = _wire(HeadersScanner("https://site.test"), Router(default=resp))
    with patch.object(HeadersScanner, "_check_https_redirect", lambda self: None):
        scanner.scan()
    return {f.title: f for f in scanner.findings}


def test_missing_hsts_is_medium_on_https():
    findings = _headers_scan(FakeResp(200, "<html></html>", url="https://site.test/"))
    assert findings["Missing Security Header: Strict-Transport-Security"].severity == Severity.MEDIUM


def test_missing_hsts_not_reported_on_plain_http():
    findings = _headers_scan(FakeResp(200, "<html></html>", url="http://site.test/"))
    assert "Missing Security Header: Strict-Transport-Security" not in findings


def test_headers_on_error_page_get_low_confidence():
    findings = _headers_scan(FakeResp(503, "<html>maintenance</html>", url="https://site.test/"))
    missing = [f for t, f in findings.items() if t.startswith("Missing Security Header")]
    assert missing and all(f.confidence <= 0.4 for f in missing)


# ---------------------------------------------------------------------------
# Core security scanner: advisory range is bounded
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version,expected", [("4.6", False), ("6.4.2", True), ("7.1.1", True), ("7.1.2", False)])
def test_cve_2026_87902_precondition_respects_range(version, expected):
    from scanners.core_security_scanner import CoreSecurityScanner

    page = FakeResp(200, '<link href="/wp-content/themes/neve/style.css">')
    scanner = _wire(CoreSecurityScanner("https://site.test"), Router(default=page))
    scanner.wp_version = version
    scanner.scan()
    assert bool(scanner.findings) is expected


# ---------------------------------------------------------------------------
# Enumeration scanner
# ---------------------------------------------------------------------------

def _enum(router):
    from scanners.enumeration_scanner import EnumerationScanner

    return _wire(EnumerationScanner("https://site.test"), router)


def test_body_class_slug_is_not_hidden_by_numeric_author_id():
    from scanners.enumeration_scanner import EnumerationScanner

    html = '<body class="archive author author-john-doe author-2 logged-out">'
    slugs = EnumerationScanner._body_class_author_slugs(html)
    assert slugs[0] == "john-doe"
    assert [s for s in slugs if EnumerationScanner._is_valid_author_slug(s)] == ["john-doe"]


def test_author_archive_enumeration_is_medium_and_reads_body_class():
    archive = FakeResp(200, '<html><body class="archive author author-alice author-1"></body></html>')
    scanner = _enum(Router({"?author=1": archive}, default=FakeResp(404)))
    scanner.MAX_AUTHORS = 1
    scanner._check_author_archives()
    finding = next(f for f in scanner.findings if f.title == "Author Archive User Enumeration")
    assert finding.raw_data["usernames"] == ["alice"]
    assert finding.severity == Severity.MEDIUM


def test_rss_display_names_are_not_reported_as_accounts():
    feed = FakeResp(200, "<rss><item><dc:creator><![CDATA[Mario Rossi]]></dc:creator></item></rss>")
    scanner = _enum(Router({"/feed/": feed}, default=FakeResp(404)))
    scanner.MAX_AUTHORS = 1
    scanner._check_author_archives()
    assert [f.title for f in scanner.findings] == ["Author Display Names Disclosed in RSS Feed"]
    finding = scanner.findings[0]
    assert finding.severity == Severity.LOW
    assert "usernames" not in finding.raw_data
    assert finding.raw_data["display_names"] == ["Mario Rossi"]


def test_login_oracle_detects_wordpress_55_message():
    body = (
        '<div id="login_error"><strong>Error:</strong> The username '
        "<strong>wsa_nonexistent_user_probe_xz99</strong> is not registered on this site.</div>"
    )
    scanner = _enum(Router(default=FakeResp(200, body)))
    scanner._check_login_oracle()
    assert [f.title for f in scanner.findings] == ["Login Form Username Oracle"]


def test_generic_login_error_is_not_an_oracle():
    body = '<div id="login_error"><strong>Error:</strong> Invalid credentials.</div>'
    scanner = _enum(Router(default=FakeResp(200, body)))
    scanner._check_login_oracle()
    assert scanner.findings == []


def test_login_page_with_register_link_is_not_open_registration():
    body = (
        '<form name="loginform" id="loginform"><input name="user_login" id="user_login">'
        '</form><p id="nav"><a href="/register/">Register</a></p>'
    )
    scanner = _enum(Router(default=FakeResp(200, body, url="https://site.test/wp-login.php?action=register")))
    scanner._check_open_registration()
    assert scanner.findings == []


def test_real_registration_form_is_medium():
    body = (
        '<form name="registerform" id="registerform"><input name="user_login">'
        '<input name="user_email"></form>'
    )
    scanner = _enum(Router(default=FakeResp(200, body, url="https://site.test/wp-login.php?action=register")))
    scanner._check_open_registration()
    assert [f.severity for f in scanner.findings] == [Severity.MEDIUM]


def test_rest_user_enumeration_is_medium():
    users = FakeResp(200, "[]", json_data=[{"slug": "admin"}])
    scanner = _enum(Router({"wp-json/wp/v2/users": users}, default=FakeResp(404)))
    scanner._check_rest_api_users()
    finding = next(f for f in scanner.findings if f.title == "REST API User Enumeration")
    assert finding.severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# Subdirectory installs
# ---------------------------------------------------------------------------

def _detector_finding(base_url):
    return Finding(
        scan_id="s", category="cms", title="WordPress CMS Detected", description="",
        severity=Severity.INFO, confidence=0.9,
        raw_data={"is_wordpress": True, "wp_confidence": 0.9, "base_url": base_url, "version": "6.4.2"},
    )


def test_wp_path_scanners_use_detected_subdirectory():
    from scanners.enumeration_scanner import EnumerationScanner
    from scanners.headers_scanner import HeadersScanner
    from scanners.orchestrator import prepare_scanner

    prior = [_detector_finding("https://site.test/blog")]
    enum = prepare_scanner(EnumerationScanner, "https://site.test", "safe-active", prior)
    headers = prepare_scanner(HeadersScanner, "https://site.test", "safe-active", prior)
    try:
        assert enum.target_url == "https://site.test/blog"
        assert headers.target_url == "https://site.test"
    finally:
        enum.close()
        headers.close()


def test_base_url_on_another_host_is_ignored():
    from scanners.orchestrator import wordpress_base_url

    assert wordpress_base_url([_detector_finding("https://evil.test/blog")], "https://site.test") == "https://site.test"
    assert wordpress_base_url([_detector_finding("https://site.test.evil/blog")], "https://site.test") == "https://site.test"


def test_prepare_scanner_keeps_passive_probes_off():
    from scanners.orchestrator import prepare_scanner
    from scanners.wp_detector import WordPressDetector

    passive = prepare_scanner(WordPressDetector, "https://site.test", "passive", [])
    active = prepare_scanner(WordPressDetector, "https://site.test", "safe-active", [])
    try:
        assert passive.ENABLE_ACTIVE_PROBE is False
        assert active.ENABLE_ACTIVE_PROBE is True
    finally:
        passive.close()
        active.close()


# ---------------------------------------------------------------------------
# Theme CVE matching
# ---------------------------------------------------------------------------

def test_collect_detected_themes_from_theme_findings():
    from core.wordpress_version import collect_detected_themes

    f = Finding(
        scan_id="s", category="information_disclosure", title="Theme Identified: astra",
        description="", severity=Severity.INFO, confidence=0.9,
        raw_data={"theme": "astra", "slug": "astra", "version": "4.1.0", "version_confidence": "low"},
    )
    themes = collect_detected_themes([f])
    assert themes == [{
        "slug": "astra", "version": "4.1.0", "version_confidence": "low",
        "source": None, "component_type": "theme",
    }]


def test_theme_components_are_matched_against_theme_records():
    from core.vulnerability_intelligence import service

    calls = []

    def fake_lookup(slug, software_type):
        calls.append((slug, software_type))
        if software_type != "theme":
            return []
        return [{
            "id": "wf-1", "cve": "CVE-2026-1111", "cvss_score": 7.5,
            "affected_ranges": [{"from_version": "0", "from_inclusive": True,
                                 "to_version": "4.2.0", "to_inclusive": False}],
        }]

    with patch.object(service.vuln_repo, "get_vulnerabilities_for_slug", side_effect=fake_lookup), \
         patch.object(service.vuln_repo, "get_kev_status", return_value=None):
        matches = service.match_scan_findings(
            None, [{"slug": "astra", "version": "4.1.0", "component_type": "theme"}]
        )
    assert calls == [("astra", "theme")]
    assert len(matches) == 1
    assert matches[0]["software_type"] == "theme"


# ---------------------------------------------------------------------------
# Outdated WordPress branches
# ---------------------------------------------------------------------------

def test_untracked_old_branch_gets_update_finding():
    from core.scan_pipeline import add_core_maintenance_findings
    from core.wordpress_version import latest_wordpress_release

    findings = add_core_maintenance_findings([], "s", "5.9.3")
    assert len(findings) == 1
    raw = findings[0].raw_data
    assert raw["recommended_version"] == latest_wordpress_release()
    assert raw["vulnerability_id"] == "wordpress-core-security-update"
    assert raw["legacy_branch"] is True


def test_current_and_future_branches_get_no_legacy_finding():
    from core.scan_pipeline import add_core_maintenance_findings
    from core.wordpress_version import latest_wordpress_release

    assert add_core_maintenance_findings([], "s", latest_wordpress_release()) == []
    assert add_core_maintenance_findings([], "s", "9.0") == []
