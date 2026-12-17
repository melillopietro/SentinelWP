"""A partial scan that never ran the checks the grade depends on (headers,
TLS, plugins) gets no grade: fewer checks mean fewer findings, so the grade
would look better than the site deserves. Real case: a full scan of a site
whose firewall dropped the scanner after a minute scored B+ with headers, TLS
and plugins never checked.

Also: active scans are paced at 500 ms by default.

No network: requests.Session is faked (see test_scan_resilience_circuit_breaker).
"""
from types import SimpleNamespace

from core import repository
from core.models import ScanResult, ScanStatus
from core.scan_coverage import (
    COVERAGE_PARTIAL, COVERAGE_UNREACHABLE, SCANNERS_REQUIRED_FOR_GRADE, missing_grade_scanners, scan_coverage,
)
from core.scan_engine import complete_scan, run_scanners
from scanners.orchestrator import SCAN_PROFILES
from tests.test_scan_coverage_false_green import DNSLike, _existing_findings, _run, _tenant_asset
from tests.test_scan_resilience_circuit_breaker import TARGET, _ctx, _prober, _Resp, _timeout, net  # noqa: F401, F811  (fixture)


def _cut_short_after(n_ok):
    return lambda m, u, n: _Resp(u) if n <= n_ok else _timeout()


def _graders():
    return [_prober(name, 3) for name in SCANNERS_REQUIRED_FOR_GRADE]


def test_every_profile_runs_the_scanners_the_grade_depends_on():
    for mode, classes in SCAN_PROFILES.items():
        names = {c.__name__ for c in classes}
        assert set(SCANNERS_REQUIRED_FOR_GRADE) <= names, mode


def test_partial_scan_without_headers_tls_plugins_is_not_graded(net):
    # The detector gets answers, the exposure probes run into the firewall and
    # the breaker skips everything after them.
    net(_cut_short_after(3))
    findings = run_scanners("s-ng", TARGET, "full",
                            scanner_classes=[_prober("Detector", 3), _prober("Exposure", 20), DNSLike, *_graders()],
                            context=_ctx())
    scan = ScanResult(id="s-ng", target_url=TARGET, status=ScanStatus.RUNNING, scan_mode="full")
    complete_scan(scan, findings)

    assert scan.status == ScanStatus.COMPLETED
    assert scan.score is None and scan.grade == "N/A"
    assert scan.notes.startswith("Partial scan, not graded (HeadersScanner, TLSScanner, PluginScanner did not run)")
    assert "(skipped: " in scan.notes
    # Still a partial scan (the site answered), not an unreachable one.
    info = scan_coverage(scan)
    assert info["state"] == COVERAGE_PARTIAL and info["graded"] is False
    assert "HeadersScanner" in info["skipped_scanners"]
    # Its findings are kept.
    assert any(f.title == "SPF record missing" for f in scan.findings)


def test_partial_scan_that_ran_the_grade_checks_keeps_its_grade(net):
    # The grading scanners run first; only a later scanner is skipped.
    net(_cut_short_after(9))
    findings = run_scanners("s-g", TARGET, "safe-active",
                            scanner_classes=[*_graders(), _prober("Exposure", 20), _prober("Robots", 3)],
                            context=_ctx())
    scan = ScanResult(id="s-g", target_url=TARGET, status=ScanStatus.RUNNING, scan_mode="safe-active")
    complete_scan(scan, findings)

    assert scan.score is not None and scan.grade not in (None, "N/A")
    assert "not graded" not in scan.notes
    info = scan_coverage(scan)
    assert info["state"] == COVERAGE_PARTIAL and info["graded"] is True


def test_unreachable_scan_is_still_reported_as_unreachable(net):
    net(lambda m, u, n: _timeout())
    findings = run_scanners("s-un", TARGET, "passive",
                            scanner_classes=[_prober("Detector", 6), DNSLike, *_graders()], context=_ctx())
    scan = ScanResult(id="s-un", target_url=TARGET, status=ScanStatus.RUNNING, scan_mode="passive")
    complete_scan(scan, findings)

    assert scan.grade == "N/A" and "not graded" not in scan.notes
    assert scan_coverage(scan)["state"] == COVERAGE_UNREACHABLE


def test_missing_grade_scanners_reads_the_skipped_list():
    assert missing_grade_scanners({"skipped_scanners": ["ThemeScanner", "TLSScanner"]}) == ["TLSScanner"]
    assert missing_grade_scanners({"skipped_scanners": []}) == []
    assert missing_grade_scanners({}) == []


def test_not_graded_scan_keeps_the_asset_risk_score(net):
    tenant, asset = _tenant_asset()
    _existing_findings(tenant, asset)

    net(_cut_short_after(3))
    scan = _run([_prober("Detector", 3), _prober("Exposure", 20), DNSLike, *_graders()], tenant, asset)

    stored = repository.get_scan(scan.id, tenant_id=tenant)
    assert stored.score is None and stored.grade == "N/A"
    assert "not graded" in stored.notes
    after = repository.get_asset(asset.id, tenant_id=tenant)
    assert after.risk_score == 42.0
    assert after.last_scan_id == scan.id
    # Triage does not bring the grade back.
    assert repository.rescore_scan(scan.id, tenant_id=tenant).grade == "N/A"


def test_scan_detail_explains_why_there_is_no_grade():
    from app import app

    scan = SimpleNamespace(status=ScanStatus.COMPLETED, grade="N/A",
                           notes="Partial scan, not graded (TLSScanner did not run): x (skipped: TLSScanner)",
                           findings=[])
    info = scan_coverage(scan, findings=[])
    assert info["state"] == COVERAGE_PARTIAL and info["skipped_scanners"] == ["TLSScanner"]

    with app.test_request_context():
        from flask import render_template_string

        html = render_template_string(
            "{% set coverage = c %}{% if coverage.graded is defined and not coverage.graded %}NO-GRADE{% endif %}",
            c=info,
        )
    assert html == "NO-GRADE"


def test_active_scans_are_paced_at_500_ms_by_default(monkeypatch):
    from config import probe_delay_seconds
    from core.scan_engine import build_scan_context

    monkeypatch.delenv("WSA_PROBE_DELAY_MS", raising=False)
    assert probe_delay_seconds() == 0.5
    assert build_scan_context(TARGET, "safe-active").probe_delay == 0.5
    assert build_scan_context(TARGET, "full").probe_delay == 0.5
    assert build_scan_context(TARGET, "passive").probe_delay == 0.0
    monkeypatch.setenv("WSA_PROBE_DELAY_MS", "120")
    assert probe_delay_seconds() == 0.12
