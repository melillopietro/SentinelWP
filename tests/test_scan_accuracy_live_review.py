"""Accuracy fixes found by comparing real scans with independent checks
(curl, openssl, dig) on a live WordPress site:

- a cache-busting hash in ?ver= ("0c838873…") is not a WordPress version;
- WordPress core assets count as a detection signal even with hashed versions;
- a Server header without a version is informational, with an exact text;
- "No WAF Detected" is not a medium-severity risk;
- SPF/DMARC findings are email security, not encryption;
- re-observed findings take the latest scanner text and severity;
- TLS 1.0/1.1 probes must not be silently disabled by the client's OpenSSL,
  and a clean TLS result is reported with its evidence.
"""
import ssl
from unittest.mock import patch

from core.lifecycle import FindingStatus
from core.models import Finding, Severity
from tests.test_step4_passive_and_false_positives import FakeResp, Router, _wire

HASHED_HOME = FakeResp(
    200,
    '<html><head>'
    '<link rel="https://api.w.org/" href="https://site.test/wp-json/" />'
    '<script type="module" src="https://site.test/wp-includes/js/dist/script-modules/interactivity/'
    'index.min.js?ver=0c838873c424e941c437"></script>'
    '<script src="https://site.test/wp-includes/js/wp-emoji-release.min.js?ver=f3cb80865bd2c66fafc79a864b1f0d36">'
    '</script>'
    '<link rel="stylesheet" href="https://site.test/wp-content/themes/devflow/style.css?ver=1.2.0">'
    '<script src="https://site.test/wp-includes/js/foo.js?ver=5381"></script>'
    '</head><body></body></html>',
    url="https://site.test/",
)


def _detect(home):
    from scanners.wp_detector import WordPressDetector

    scanner = _wire(WordPressDetector("https://site.test"), Router({"site.test": home}))
    scanner.ENABLE_SUBDIR_PROBE = False
    return scanner.scan()


def test_hashed_asset_versions_are_not_a_wordpress_version():
    findings = _detect(HASHED_HOME)
    titles = [f.title for f in findings]
    assert not any(t.startswith("WordPress Version Exposed") for t in titles)
    detected = next(f for f in findings if f.title == "WordPress CMS Detected")
    assert detected.raw_data.get("version") in (None, "", "Unknown")
    assert "version not disclosed" in detected.description


def test_core_assets_with_hashed_versions_still_count_as_a_signal():
    detected = next(f for f in _detect(HASHED_HOME) if f.title == "WordPress CMS Detected")
    assert "WordPress core scripts/stylesheets detected in /wp-includes/" in detected.raw_data["evidence"]
    assert detected.confidence >= 0.6


def test_real_dotted_versions_are_still_read():
    from scanners.wp_detector import _clean_version

    assert _clean_version("6.4.2") == "6.4.2"
    assert _clean_version("6.5-RC1") == "6.5-RC1"
    assert _clean_version("0") is None and _clean_version("5381") is None
    home = FakeResp(200, '<html><script src="https://site.test/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2">'
                         '</script><a href="/wp-content/x">x</a></html>', url="https://site.test/")
    findings = _detect(home)
    assert any(f.title == "WordPress Version Exposed: 6.4.2" for f in findings)


def _headers_scan(headers):
    from scanners.headers_scanner import HeadersScanner

    resp = FakeResp(200, "<html></html>", headers=headers, url="https://site.test/")
    scanner = _wire(HeadersScanner("https://site.test"), Router(default=resp))
    return scanner.scan()


def test_server_header_without_version_is_informational():
    server = [f for f in _headers_scan({"Server": "nginx"}) if "Server" in f.title]
    assert len(server) == 1
    assert server[0].severity == Severity.INFO
    assert "no version" in server[0].description and "nginx" in server[0].description


def test_server_header_with_version_is_reported_once():
    titles = [f.title for f in _headers_scan({"Server": "Apache/2.4.41 (Ubuntu)"}) if "Server" in f.title]
    assert titles == ["Server Banner Reveals Version Details"]


def test_passive_no_waf_is_informational():
    from scanners.waf_scanner import WAFScanner

    scanner = _wire(WAFScanner("https://site.test"), Router({"site.test": FakeResp(200, "<html></html>")}))
    scanner.scan()
    no_waf = next(f for f in scanner.findings if f.title == "No WAF Detected")
    assert no_waf.severity == Severity.INFO


def test_dns_email_findings_are_email_security():
    import inspect

    from scanners import dns_scanner

    source = inspect.getsource(dns_scanner)
    assert 'category="encryption"' not in source and 'category="email_security"' in source


def test_reobserved_finding_takes_latest_text_and_severity_but_keeps_lifecycle():
    from core.finding_refresh import refresh_from_observation

    stored = Finding(category="configuration", title="No WAF Detected", severity=Severity.MEDIUM, confidence=0.4,
                     description="old text", raw_data={"source_scanner": "WAFScanner", "old": 1})
    stored.status = FindingStatus.IN_PROGRESS.value if hasattr(FindingStatus, "IN_PROGRESS") else "IN_PROGRESS"
    stored.priority_score, stored.priority_band = 50.0, "P3"
    observed = Finding(category="configuration", title="No WAF Detected", severity=Severity.INFO, confidence=0.4,
                       description="new text", raw_data={"wafs": []})
    changed = refresh_from_observation(stored, observed)
    assert changed is True
    assert stored.severity == Severity.INFO and stored.description == "new text"
    assert stored.raw_data == {"wafs": [], "source_scanner": "WAFScanner"}
    assert str(stored.status).endswith("IN_PROGRESS")
    assert stored.priority_score != 50.0


def test_legacy_tls_outcome_tells_client_limits_from_server_refusals():
    from scanners.tls_scanner import _legacy_outcome

    client = ssl.SSLError(1, "no protocols"); client.reason = "NO_PROTOCOLS_AVAILABLE"
    server = ssl.SSLError(1, "alert"); server.reason = "TLSV1_ALERT_PROTOCOL_VERSION"
    assert _legacy_outcome(client).startswith("not tested")
    assert _legacy_outcome(server) == "refused"


def test_legacy_tls_probe_lowers_the_client_security_level():
    """Without SECLEVEL=0 OpenSSL 3+ cannot even offer TLS 1.0/1.1."""
    from scanners.tls_scanner import TLSScanner

    seen = []
    real = ssl.SSLContext.set_ciphers

    def spy(self, spec):
        seen.append(spec)
        return real(self, spec)

    scanner = TLSScanner("https://site.test")
    scanner._summary = {"hostname": "site.test", "port": 443, "certificate": None, "legacy_protocols": {}}
    with patch.object(ssl.SSLContext, "set_ciphers", spy), \
         patch("scanners.tls_scanner.guarded_create_connection", side_effect=ConnectionRefusedError("x")):
        scanner._check_protocols("site.test", 443)
    assert "DEFAULT:@SECLEVEL=0" in seen


def test_tls_summary_reports_verified_facts():
    from scanners.tls_scanner import TLSScanner

    scanner = TLSScanner("https://site.test")
    scanner._summary = {
        "hostname": "site.test", "port": 443,
        "certificate": {"subject": "site.test", "issuer": "R11 (Let's Encrypt)", "not_after": "2027-02-20",
                        "days_left": 68, "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
        "legacy_protocols": {"TLSv1.0": "refused", "TLSv1.1": "refused"},
    }
    scanner._emit_summary()
    f = scanner.findings[-1]
    assert f.title == "TLS Configuration Summary" and f.severity == Severity.INFO
    assert "TLSv1.3" in f.description and "2027-02-20" in f.description and "TLSv1.0 refused" in f.description
