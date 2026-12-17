"""Scan history (first/previous comparison), software inventory, priorities and
the report layer built on them. No network: the repository is stubbed."""
import io
from types import SimpleNamespace

import pytest

from core.models import Finding, Severity
from core.presentation import findings_by_priority, software_inventory, tidy_text


def _f(title, sev, category="headers", fid=None, **raw):
    f = Finding(category=category, title=title, severity=sev, confidence=0.9,
                description=f"{title} description", remediation=f"Fix {title}", raw_data=raw or {})
    if fid:
        f.id = fid
    return f


def _scan(sid, started, score, grade, mode="passive", findings=None, **kw):
    base = dict(id=sid, asset_id="asset-1", tenant_id="default-tenant", target_url="https://example.org",
                score=score, grade=grade, status="completed", scan_mode=mode, started_at=started,
                completed_at=started, notes="", is_wordpress=True, wp_version="Unknown",
                wp_version_source=None, whois_info="", findings=findings or [])
    base.update(kw)
    return SimpleNamespace(**base)


class _Scans(list):
    obs = None


@pytest.fixture
def history_repo(monkeypatch):
    """Three passive scans of one asset plus an unreachable (N/A) one."""
    from core import repository
    import core.scan_history as sh

    scans = _Scans([
        _scan("s1", "2026-12-01T10:00:00", 27.7, "B+"),
        _scan("s2", "2026-12-05T10:00:00", None, "N/A"),
        _scan("s3", "2026-12-08T10:00:00", 19.5, "A"),
        _scan("s4", "2026-12-14T10:00:00", 3.1, "A+"),
    ])
    obs = repository_obs = {
        "s1": {"csp": "medium", "dmarc-none": "medium", "server": "low", "coop": "low"},
        "s3": {"dmarc-none": "medium", "server": "low", "coop": "low"},
        "s4": {"dmarc-q": "low", "server": "info", "coop": "low", "xfo": "low"},
    }
    titles = {"csp": "Missing Security Header: Content-Security-Policy",
              "dmarc-none": "DMARC Configured (Policy: NONE)", "dmarc-q": "DMARC Configured (Policy: QUARANTINE)",
              "server": "Information Disclosure Header: Server", "coop": "Missing Security Header: COOP",
              "xfo": "Missing Security Header: X-Frame-Options"}
    monkeypatch.setattr(repository, "list_scans", lambda limit=500, filters=None: list(scans))
    monkeypatch.setattr(repository, "get_observations_for_scan", lambda sid, tenant_id=None: [
        SimpleNamespace(finding_id=k, severity=v) for k, v in obs.get(sid, {}).items()])
    monkeypatch.setattr(repository, "get_finding", lambda fid, tenant_id=None: SimpleNamespace(title=titles[fid]))
    monkeypatch.setattr(sh, "_coverage_state", lambda scan: "complete")
    scans.obs = repository_obs
    return scans


def test_history_compares_with_first_and_previous_scan(history_repo):
    from core.scan_history import build_history, trend_label

    h = build_history(history_repo[-1])
    assert h["count"] == 4 and [p["grade"] for p in h["points"]] == ["B+", "N/A", "A", "A+"]
    assert h["points"][1]["score"] is None  # unreachable scans are listed, never compared
    assert h["first"]["id"] == "s1" and h["previous"]["id"] == "s3"
    assert h["score_change_first"] == -24.6 and trend_label(h["score_change_first"]) == "improved by 24.6 points"
    assert h["resolved"] == ["Missing Security Header: Content-Security-Policy"]
    assert h["changed"] == [{"before": "DMARC Configured (Policy: NONE)",
                             "after": "DMARC Configured (Policy: QUARANTINE)"}]
    assert h["reclassified"] == ["Information Disclosure Header: Server"]  # now info: not a fix
    assert h["new"] == ["Missing Security Header: X-Frame-Options"]
    assert h["persisting"] == 1 and h["open_now"] == 3
    assert h["resolution_confirmed"] and not h["baseline"]


def test_a_changed_issue_is_not_reported_as_fixed_in_later_scans(history_repo):
    from core.scan_history import build_history

    later = _scan("s5", "2026-12-15T10:00:00", 3.1, "A+")
    history_repo.append(later)
    history_repo.obs["s5"] = dict(history_repo.obs["s4"])
    h = build_history(later)
    # DMARC was already QUARANTINE in the previous scan: still "improved" since the first, never "fixed".
    assert "DMARC Configured (Policy: NONE)" not in h["resolved"]
    assert h["changed"] == [{"before": "DMARC Configured (Policy: NONE)",
                             "after": "DMARC Configured (Policy: QUARANTINE)"}]
    assert h["new"] == []


def test_history_prefers_scans_of_the_same_mode(history_repo):
    from core.scan_history import build_history

    active = _scan("s5", "2026-12-14T11:00:00", 40.0, "B", mode="safe-active")
    history_repo.append(active)
    h = build_history(active)
    # No earlier safe-active scan: falls back to passive, and says so.
    assert h["compared_mode"] == "passive"
    history_repo.append(_scan("s6", "2026-12-14T12:00:00", 35.0, "B", mode="safe-active"))
    h = build_history(history_repo[-1])
    assert h["compared_mode"] == "safe-active" and h["first"]["id"] == "s5"


def test_first_scan_is_the_baseline(history_repo):
    from core.scan_history import build_history, trend_label

    h = build_history(history_repo[0])
    assert h["baseline"] and h["first"] is None and h["score_change_first"] is None
    assert trend_label(0.0) == "unchanged" and trend_label(1) == "worsened by 1 point"
    assert build_history(SimpleNamespace(id="x", asset_id=None)) is None


def test_history_failure_does_not_break_the_report(monkeypatch):
    from core import repository
    from core.scan_history import build_history

    def boom(**kw):
        raise RuntimeError("db down")
    monkeypatch.setattr(repository, "list_scans", boom)
    assert build_history(_scan("s1", "2026-12-01T10:00:00", 1.0, "A+")) is None


def test_software_inventory_links_vulnerabilities_to_components():
    findings = [
        _f("Theme Identified: devflow", Severity.INFO, slug="devflow", version="1.2.0", version_confidence="low"),
        _f("Plugin Detected: polylang", Severity.INFO, type="plugin", slug="polylang", version="3.9.3",
           source="HTML asset ?ver= parameter"),
        _f("Plugin Detected: complianz-gdpr", Severity.INFO, type="plugin", slug="complianz-gdpr"),
        _f("Vulnerability: CVE-2026-2 in polylang", Severity.HIGH, category="vulnerability_intelligence",
           cve="CVE-2026-2", software_type="plugin", slug="polylang", patched_version='["3.9.4"]'),
        _f("Vulnerability: CVE-2026-1 in wordpress", Severity.CRITICAL, category="vulnerability_intelligence",
           cve="CVE-2026-1", software_type="core", slug="wordpress", kev_listed=True),
        _f("WordPress Core Branch Outdated", Severity.MEDIUM, detected_version="5.2.20",
           recommended_version="7.1.2"),
        _f("DMARC Configured (Policy: QUARANTINE)", Severity.LOW, dmarc_present=True, policy="quarantine"),
    ]
    inv = software_inventory(_scan("s", "2026-12-14", 50, "C", wp_version="5.2.20"), findings)
    wp = inv["wordpress"]
    assert wp["version"] == "5.2.20" and wp["status"] == "outdated" and wp["latest"] == "7.1.2"
    assert wp["vulns"][0]["id"] == "CVE-2026-1" and wp["vulns"][0]["kev"]
    assert inv["themes"][0]["slug"] == "devflow" and inv["themes"][0]["version"] == "1.2.0"
    plugins = {p["slug"]: p for p in inv["plugins"]}
    assert inv["plugins"][0]["slug"] == "polylang"  # vulnerable plugins first
    assert plugins["polylang"]["vulns"][0]["fixed_in"] == "3.9.4"
    assert plugins["complianz-gdpr"]["version"] is None and not plugins["complianz-gdpr"]["vulns"]
    assert inv["email"]["dmarc"] == "quarantine"

    hidden = software_inventory(_scan("s", "2026-12-14", 3, "A+"), [])
    assert hidden["wordpress"]["status"] == "version hidden"


def test_findings_are_grouped_by_priority():
    groups = findings_by_priority([
        _f("KEV vuln", Severity.HIGH, category="vulnerability_intelligence", kev_listed=True, cve="CVE-1"),
        _f("No HTTPS redirect", Severity.HIGH),
        _f("Outdated plugin", Severity.MEDIUM, category="vulnerability_intelligence", cve="CVE-2"),
        _f("Missing CSP", Severity.MEDIUM),
        _f("Theme", Severity.INFO),
    ])
    assert [(g["code"], [f.title for f in g["findings"]]) for g in groups] == [
        ("P1", ["KEV vuln"]), ("P2", ["No HTTPS redirect"]), ("P3", ["Outdated plugin"]), ("P4", ["Missing CSP"])]
    assert groups[0]["window"] == "within 48 hours"


def test_tidy_text_cleans_legacy_version_dumps():
    assert tidy_text('CVE-1 affects x (range: [{"a": 1}]). Patched in: ["7.1.2"].') == "CVE-1 affects x. Fixed in 7.1.2."
    assert tidy_text('Update to patched version: ["7.1.2"]') == "Update to version 7.1.2"
    assert tidy_text(None) == ""


@pytest.mark.parametrize("record,policy,severity", [
    ("v=DMARC1; p=reject; rua=mailto:a@example.org", "reject", Severity.INFO),
    ("v=DMARC1; p=quarantine; pct=100", "quarantine", Severity.LOW),
    ("v=DMARC1; p=none; sp=reject", "none", Severity.MEDIUM),  # sp= is not the domain policy
])
def test_dmarc_policy_sets_severity_and_advice(monkeypatch, record, policy, severity):
    from scanners.dns_scanner import DNSScanner

    scanner = DNSScanner("https://example.org")
    monkeypatch.setattr(scanner, "_query_doh_txt", lambda name: [record])
    scanner._check_dmarc("example.org")
    f = scanner.findings[-1]
    assert f.raw_data["policy"] == policy and f.severity == severity
    if policy == "quarantine":
        assert "p=reject" in f.remediation and "'none'" not in f.remediation


def test_reports_include_history_inventory_and_disclaimer(history_repo):
    from openpyxl import load_workbook
    from reports.generator import generate_excel_report, generate_html_report, generate_pdf_report

    scan = history_repo[-1]
    scan.findings = [_f("Plugin Detected: polylang", Severity.INFO, type="plugin", slug="polylang", version="3.9.3"),
                     _f("Missing Security Header: X-Frame-Options", Severity.LOW)]
    html = generate_html_report(scan)
    assert "Security posture over time" in html and "<polyline" in html
    assert "Fixed since the first scan" in html and "Content-Security-Policy" in html
    assert "polylang" in html and "3.9.3" in html and "Disclaimer" in html
    assert generate_pdf_report(scan)[:4] == b"%PDF"
    wb = load_workbook(io.BytesIO(generate_excel_report(scan)))
    trend = [r for r in wb["Trend"].iter_rows(values_only=True)]
    assert trend[1][3] == "A+" and trend[1][4] == "this report"
    software = [r[1] for r in wb["Software"].iter_rows(min_row=2, values_only=True)]
    assert "polylang" in software


def test_brand_logo_and_favicon():
    from core.brand import FAVICON_SVG, brand_logo, logo_svg

    assert b"<svg" in (FAVICON_SVG if isinstance(FAVICON_SVG, bytes) else FAVICON_SVG.encode())
    a, b = logo_svg(40, "a"), logo_svg(40, "b")
    assert 'width="40"' in a and a != b  # unique gradient ids per instance
    assert str(brand_logo(28, "top")).startswith("<svg")


def test_reports_of_an_unreachable_scan_skip_the_comparison(history_repo):
    from reports.generator import generate_html_report, generate_pdf_report

    html = generate_html_report(history_repo[1])  # s2: N/A
    assert "could not reach the site" in html and "the score has" not in html
    assert generate_pdf_report(history_repo[1])[:4] == b"%PDF"
