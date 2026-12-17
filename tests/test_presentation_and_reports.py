"""Scan presentation helpers and the reports built on them.

The scan page and the HTML/PDF/Excel reports share core.presentation, so
they agree on what needs fixing, the action plan and the scan facts.
"""
import io
from datetime import date
from types import SimpleNamespace

from openpyxl import load_workbook

from core.models import Finding, Severity
from core.presentation import (
    action_plan,
    category_bars,
    category_label,
    domain_info,
    scan_summary,
    severity_bar,
    split_findings,
)


def _f(title, sev, category="headers", **raw):
    return Finding(category=category, title=title, severity=sev, confidence=0.9,
                   description=f"{title} description", remediation=f"Fix {title}", raw_data=raw or {})


def _scan(findings, **kw):
    base = dict(id="abcdef12-0000", target_url="https://example.org", score=19.5, grade="A",
                status="completed", scan_mode="passive", notes="", is_wordpress=True,
                wp_version="Unknown", wp_version_source=None, whois_info="Registrar X (Expires: 2027-11-22)",
                started_at="2026-12-14T10:00:00+00:00", completed_at="2026-12-14T10:01:05+00:00",
                findings=findings)
    base.update(kw)
    return SimpleNamespace(**base)


def test_category_labels_are_readable():
    assert category_label("email_security") == "Email security"
    assert category_label("vulnerability_intelligence") == "Known vulnerabilities"
    assert category_label("encryption") == "TLS / encryption"
    assert category_label("some_new_thing") == "Some new thing"
    assert category_label(None)


def test_split_keeps_info_as_observations_and_sorts_by_severity():
    findings = [_f("I", Severity.INFO), _f("L", Severity.LOW), _f("C", Severity.CRITICAL), _f("M", Severity.MEDIUM)]
    actions, observations = split_findings(findings)
    assert [f.title for f in actions] == ["C", "M", "L"]
    assert [f.title for f in observations] == ["I"]


def test_severity_bar_adds_up_to_100():
    bar = severity_bar({"critical": 1, "high": 1, "medium": 9, "low": 7, "info": 8})
    assert sum(seg["pct"] for seg in bar) == 100
    assert severity_bar({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}) == []


def test_action_plan_follows_the_findings_present():
    assert action_plan([_f("Observation", Severity.INFO)]) == []

    plan = action_plan([
        _f("Vulnerability: CVE-1 in core", Severity.CRITICAL, category="vulnerability_intelligence", kev_listed=True),
        _f("No HTTP to HTTPS Redirect", Severity.HIGH),
        _f("WordPress Core Branch Outdated", Severity.MEDIUM, category="configuration"),
        _f("Missing Security Header: Content-Security-Policy", Severity.MEDIUM),
        _f("Missing Security Header: Referrer-Policy", Severity.LOW),
        _f("DMARC Configured (Policy: NONE)", Severity.MEDIUM, category="email_security"),
    ])
    assert [s["key"] for s in plan] == ["urgent", "high", "software", "hardening"]
    hardening = plan[-1]
    # Missing headers are folded into one line.
    assert "Add 2 missing security headers: Content-Security-Policy, Referrer-Policy" in hardening["items"]
    assert "DMARC Configured (Policy: NONE)" in hardening["items"]
    assert hardening["count"] == 3 and hardening["more"] == 0


def test_action_plan_caps_long_steps():
    findings = [_f(f"Hardening item {i}", Severity.LOW) for i in range(9)]
    step = action_plan(findings)[0]
    assert len(step["items"]) == 6 and step["more"] == 3


def test_domain_info_flags_an_expiring_domain():
    info = domain_info("Aruba s.p.a. (Expires: 2026-12-15)", today=date(2026, 12, 14))
    assert info == {"registrar": "Aruba s.p.a.", "expires": "2026-12-15", "days_left": 1, "expiring": True}
    far = domain_info("whois.register.it (Expires: 2027-11-22)", today=date(2026, 12, 14))
    assert far["expiring"] is False and far["days_left"] == 343
    assert domain_info(None) is None
    assert domain_info("Registrar only")["expires"] is None


def test_category_bars_sorted_and_scaled():
    bars = category_bars({
        "headers": {"count": 6, "max_severity": "medium", "weighted_score": 10.0},
        "email_security": {"count": 2, "max_severity": "medium", "weighted_score": 5.0},
        "exposure": {"count": 1, "max_severity": "info", "weighted_score": 0},
    })
    assert [b["label"] for b in bars] == ["HTTP headers", "Email security"]
    assert bars[0]["pct"] == 100 and bars[1]["pct"] == 50


def test_scan_summary_reads_tls_and_duration():
    tls = _f("TLS Configuration Summary", Severity.INFO, category="encryption",
             tls={"protocol": "TLSv1.3", "not_after": "2027-02-20", "days_left": 68})
    summary = scan_summary(_scan([tls, _f("Missing Security Header: Content-Security-Policy", Severity.MEDIUM)]))
    assert summary["tls"]["protocol"] == "TLSv1.3"
    assert summary["duration"] == "1 min 05 s"
    assert summary["action_count"] == 1 and summary["counts"]["info"] == 1
    assert summary["wp_headline"] == "WordPress" and summary["wp_detail"] == "version not disclosed"


def _report_scan():
    return _scan([
        _f("Vulnerability: CVE-2026-1 in wordpress", Severity.CRITICAL, category="vulnerability_intelligence",
           kev_listed=True, cve="CVE-2026-1", patched_version='["7.1.2"]', detected_version="5.2.20"),
        _f("Missing Security Header: Content-Security-Policy", Severity.MEDIUM),
        _f("Theme Identified: example", Severity.INFO, category="information_disclosure"),
    ], score=67.2, grade="D")


def test_html_report_has_a_tailored_plan_and_separate_observations():
    from reports.generator import generate_html_report

    out = generate_html_report(_report_scan())
    assert "PHASE 1" not in out  # no fixed boilerplate plan
    assert "Fix now" in out and "within 48 hours" in out
    assert "Findings by priority" in out and "Observations" in out
    assert "Known vulnerabilities" in out and "vulnerability_intelligence" not in out
    assert "fixed in <b>7.1.2</b>" in out
    # Cover, history baseline, software inventory, methodology and disclaimer.
    assert "SECURITY ASSESSMENT REPORT" in out and "<svg" in out
    assert "Baseline assessment" in out
    assert "Technology stack and software inventory" in out and "Disclaimer" in out
    # Observations are a table, not finding cards with a mitigation box.
    assert out.count('<article class="finding"') == 2 and out.count("Mitigation.") == 2
    assert "Theme Identified: example" in out
    assert 'data-search="' in out  # the search box filters on this


def test_pdf_and_excel_reports_use_the_same_plan():
    from reports.generator import generate_excel_report, generate_pdf_report

    scan = _report_scan()
    assert generate_pdf_report(scan)[:4] == b"%PDF"
    wb = load_workbook(io.BytesIO(generate_excel_report(scan)))
    summary_values = [c.value for row in wb["Executive Summary"].iter_rows() for c in row if c.value]
    assert any(str(v).startswith("Fix now (within 48 hours)") for v in summary_values)
    assert "Scan Mode" in summary_values and "Coverage" in summary_values
    detail = wb["Findings Detail"]
    rows = list(detail.iter_rows(min_row=2, values_only=True))
    assert [r[0] for r in rows] == ["CRITICAL", "MEDIUM", "INFO"]
    assert rows[0][4] == "Known vulnerabilities" and rows[2][1] == "Observation"
    assert rows[0][2] == "P1" and rows[2][2] is None
    assert {"Trend", "Software"} <= set(wb.sheetnames)
    assert detail.freeze_panes == "A2"


def test_pdf_with_dozens_of_core_vulnerabilities_still_builds():
    """An old core (5.2.20) matched ~70 advisories, each listing every backport:
    the inventory row grew taller than a page and the PDF failed (LayoutError)."""
    from reports.generator import generate_pdf_report

    backports = ", ".join(f"{m}.{n}.{30 + n}" for m in (4, 5, 6) for n in range(10)) + ", 7.1.5"
    findings = [
        _f(f"Vulnerability: CVE-2026-{1000 + i} — wordpress 5.2.20", Severity.HIGH if i % 3 else Severity.MEDIUM,
           category="vulnerability_intelligence", cve=f"CVE-2026-{1000 + i}", slug="wordpress",
           software_type="core", vulnerability_id=f"v{i}", patched_version=backports, kev_listed=(i == 5))
        for i in range(70)
    ]
    scan = _scan(findings, wp_version="5.2.20", wp_version_source="meta_generator", score=84.2, grade="E")
    assert generate_pdf_report(scan)[:4] == b"%PDF"


def test_fix_for_picks_the_backport_of_the_detected_branch():
    from reports.pdf_report import _fix_for

    listed = "4.7.40, 5.2.31, 6.7.12, 7.1.5"
    assert _fix_for(listed, "5.2.20") == "5.2.31"
    assert _fix_for(listed, "6.0.1") == "6.7.12"
    assert _fix_for(listed, None) == "4.7.40 … 7.1.5"
    assert _fix_for("3.2.1", "3.0") == "3.2.1"
