"""Regression tests for real requests.Response truthiness on HTTP 4xx/5xx.

In `requests`, `bool(Response)` is `Response.ok` (False for status >= 400).
Scanners that inspect 401/403/405/501 responses must check `resp is None`,
never `if not resp:` or `if resp and resp.status_code == 403:`.
"""
import requests

from scanners.enumeration_scanner import EnumerationScanner
from scanners.exposure_scanner import ExposureScanner
from scanners.headers_scanner import HeadersScanner
from scanners.plugin_scanner import PluginScanner
from scanners.waf_scanner import WAFScanner


def _real_response(status_code: int, body: str = "", headers: dict | None = None, url: str = "https://example.com/") -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp._content = body.encode("utf-8")
    resp.url = url
    if headers:
        resp.headers.update(headers)
    assert bool(resp) is (status_code < 400)
    return resp


def test_plugin_scanner_detects_403_directory_with_real_response(monkeypatch):
    scanner = PluginScanner("https://example.com")
    scanner.ENABLE_ACTIVE_PROBE = True

    def fake_get(url, **kwargs):
        if url == "https://example.com":
            return _real_response(200, "<html></html>", url=url)
        if url.endswith("/classic-editor/readme.txt"):
            return _real_response(200, "=== Classic Editor ===\nStable tag: 1.6.2\n", url=url)
        return _real_response(404, "", url=url)

    def fake_head(url, **kwargs):
        if "/classic-editor/" in url or "/akismet/" in url:
            return _real_response(403, "", url=url)
        return _real_response(404, "", url=url)

    monkeypatch.setattr(scanner, "_get", fake_get)
    monkeypatch.setattr(scanner, "_head", fake_head)

    findings = scanner.scan()
    by_slug = {
        f.raw_data["slug"]: f.raw_data
        for f in findings
        if f.category == "plugins" and "slug" in (f.raw_data or {})
    }
    assert "classic-editor" in by_slug
    assert by_slug["classic-editor"]["version"] == "1.6.2"
    assert "akismet" in by_slug


def test_plugin_scanner_respects_global_403_canary_with_real_response(monkeypatch):
    scanner = PluginScanner("https://example.com")
    scanner.ENABLE_ACTIVE_PROBE = True

    def fake_get(url, **kwargs):
        if url == "https://example.com":
            return _real_response(200, "<html></html>", url=url)
        if url.endswith("/classic-editor/readme.txt"):
            return _real_response(200, "Stable tag: 1.6.2\n", url=url)
        return _real_response(403, "", url=url)

    # Every plugin path (including the random canary) returns HTTP 403
    monkeypatch.setattr(scanner, "_get", fake_get)
    monkeypatch.setattr(scanner, "_head", lambda url, **kw: _real_response(403, "", url=url))

    findings = scanner.scan()
    slugs = {f.raw_data["slug"] for f in findings if f.category == "plugins" and "slug" in (f.raw_data or {})}
    # Only readme-corroborated plugin is accepted; uncorroborated 403s must not flood
    assert slugs == {"classic-editor"}


def test_waf_scanner_detects_active_403_blocking_with_real_response(monkeypatch):
    scanner = WAFScanner("https://example.com")
    scanner.ENABLE_ACTIVE_PROBE = True  # exercises the active-profile probe

    def fake_get(url, **kwargs):
        if "<script>" in url:
            return _real_response(403, "Forbidden by WAF", url=url)
        return _real_response(200, "<html>ok</html>", url=url)

    monkeypatch.setattr(scanner, "_get", fake_get)
    findings = scanner.scan()
    titles = [f.title for f in findings]
    assert "WAF Actively Blocking Malicious Requests" in titles
    assert "No WAF Detected" not in titles


def test_exposure_scanner_detects_xmlrpc_405_with_real_response(monkeypatch):
    scanner = ExposureScanner("https://example.com")
    monkeypatch.setattr(scanner, "_get", lambda url, **kw: _real_response(405, "", url=url))
    scanner._check_xmlrpc()
    assert any("405" in f.title for f in scanner.findings)


def test_enumeration_scanner_reports_protected_rest_users_on_401(monkeypatch):
    scanner = EnumerationScanner("https://example.com")

    def fake_get(url, **kwargs):
        if "/wp-json/wp/v2/users" in url:
            return _real_response(401, '{"code":"rest_not_logged_in"}', url=url)
        return _real_response(403, "", url=url)

    monkeypatch.setattr(scanner, "_get", fake_get)
    scanner._check_rest_api_users()
    assert any("Protected (401)" in f.title for f in scanner.findings)


def test_headers_scanner_inspects_403_response_headers(monkeypatch):
    scanner = HeadersScanner("https://example.com")
    monkeypatch.setattr(
        scanner,
        "_get",
        lambda url, **kw: _real_response(403, "Forbidden", headers={"Server": "nginx"}, url=url),
    )
    findings = scanner.scan()
    titles = [f.title for f in findings]
    assert "Unable to Retrieve Headers" not in titles
    assert any("Missing Security Header" in t for t in titles)


def test_plugin_scanner_soft404_site_corroborates_via_readme(monkeypatch):
    scanner = PluginScanner("https://example.com")
    scanner.ENABLE_ACTIVE_PROBE = True

    def fake_get(url, **kwargs):
        if url == "https://example.com":
            return _real_response(200, "<html></html>", headers={"Content-Type": "text/html"}, url=url)
        if url.endswith("/really-simple-ssl/readme.txt"):
            return _real_response(
                200,
                "=== Really Simple SSL ===\nStable tag: 7.0.0\n",
                headers={"Content-Type": "text/plain"},
                url=url,
            )
        # Missing paths return a 200 OK HTML soft-404 page (even containing "Version: 9.9")
        return _real_response(
            200,
            "<!DOCTYPE html><html><body>Not found — Version: 9.9</body></html>",
            headers={"Content-Type": "text/html"},
            url=url,
        )

    monkeypatch.setattr(scanner, "_get", fake_get)
    monkeypatch.setattr(scanner, "_head", lambda url, **kw: _real_response(200, "", url=url))
    monkeypatch.setattr(scanner, "is_soft_404", lambda url: True)

    findings = scanner.scan()
    by_slug = {
        f.raw_data["slug"]: f.raw_data
        for f in findings
        if f.category == "plugins" and "slug" in (f.raw_data or {})
    }
    assert set(by_slug.keys()) == {"really-simple-ssl"}
    assert by_slug["really-simple-ssl"]["version"] == "7.0.0"
