"""No "false green": a scan of a target that never answered must not get an
A+ grade, must not call the site "Not WordPress", and must not overwrite the
asset's posture or close its open findings. A partial scan keeps its score
but does not treat findings of the skipped scanners as fixed.

No network: requests.Session is faked (see test_scan_resilience_circuit_breaker).
Each test uses its own tenant so the session database can be shared.
"""
import uuid
from unittest.mock import patch

import pytest

from core import repository
from core.lifecycle import FindingStatus
from core.models import Asset, Finding, ScanResult, ScanStatus, Severity, Tenant
from core.scan_coverage import (
    COVERAGE_COMPLETE, COVERAGE_PARTIAL, COVERAGE_UNREACHABLE, coverage_from_findings, resolution_scope,
)
from core.scan_engine import PARTIAL_SCAN_TITLE_UNREACHABLE, complete_scan, run_scanners
from scanners.base import BaseScanner
from tests.test_scan_resilience_circuit_breaker import TARGET, _ctx, _prober, _Resp, _timeout, net  # noqa: F401, F811  (fixture)

DNSLike = type("DNSLike", (BaseScanner,), {
    "REQUIRES_TARGET": False,
    "scan": lambda self: [Finding(category="dns", title="SPF record missing", severity=Severity.LOW,
                                  confidence=0.9)],
})


def _partial_finding(findings):
    return next(f for f in findings if (f.raw_data or {}).get("scan_partial"))


# ---------------------------------------------------------------------------
# Engine: complete / partial / unreachable
# ---------------------------------------------------------------------------

def test_target_down_from_the_start_is_unreachable(net):
    net(lambda m, u, n: _timeout())
    findings = run_scanners("s-down", TARGET, "safe-active",
                            scanner_classes=[_prober("Detector", 3), _prober("Exposure", 20), DNSLike,
                                             _prober("Plugins", 20)],
                            context=_ctx())
    raw = _partial_finding(findings).raw_data
    assert raw["coverage"] == COVERAGE_UNREACHABLE
    assert raw["http_responses_received"] == 0
    # Detector ran to its end but every request timed out: it may not resolve findings.
    assert raw["completed_scanners"] == ["DNSLike"]
    assert raw["failed_scanners"] == ["Detector", "Exposure"]
    assert raw["skipped_scanners"] == ["Plugins"]
    assert "Exposure" in raw["interrupted_scanners"]
    assert coverage_from_findings(findings)["state"] == COVERAGE_UNREACHABLE
    assert resolution_scope(findings) == set()


def test_unreachable_even_when_too_few_failures_open_the_breaker(net):
    net(lambda m, u, n: _timeout())
    findings = run_scanners("s-few", TARGET, "passive", scanner_classes=[_prober("Detector", 2), DNSLike],
                            context=_ctx())
    info = _partial_finding(findings)
    assert info.title == PARTIAL_SCAN_TITLE_UNREACHABLE
    assert info.raw_data["coverage"] == COVERAGE_UNREACHABLE
    assert "No HTTP response was received" in info.description


def test_only_429_answers_count_as_unreachable(net):
    net(lambda m, u, n: _Resp(u, status=429, headers={"Retry-After": "0"}))
    findings = run_scanners("s-429", TARGET, "safe-active", scanner_classes=[_prober("Detector", 10)],
                            context=_ctx(retry_after_cap=0))
    assert coverage_from_findings(findings)["state"] == COVERAGE_UNREACHABLE


def test_answers_then_silence_is_partial(net):
    net(lambda m, u, n: _Resp(u) if n <= 3 else _timeout())
    findings = run_scanners("s-part", TARGET, "safe-active",
                            scanner_classes=[_prober("Detector", 3), _prober("Exposure", 20), _prober("Plugins", 5)],
                            context=_ctx())
    info = coverage_from_findings(findings)
    assert info["state"] == COVERAGE_PARTIAL
    assert info["completed_scanners"] == ["Detector"]
    assert info["skipped_scanners"] == ["Plugins"]
    assert resolution_scope(findings) == {"Detector"}
    produced = [f for f in findings if f.title == "Detector done"][0]
    assert produced.raw_data["source_scanner"] == "Detector"


def test_healthy_target_is_complete_and_adds_no_partial_finding(net):
    net(lambda m, u, n: _Resp(u))
    findings = run_scanners("s-ok", TARGET, "safe-active", scanner_classes=[_prober("Detector", 3), DNSLike],
                            context=_ctx())
    assert coverage_from_findings(findings)["state"] == COVERAGE_COMPLETE
    assert resolution_scope(findings) is None
    assert not any((f.raw_data or {}).get("scan_partial") for f in findings)


# ---------------------------------------------------------------------------
# complete_scan: score / grade / WordPress status
# ---------------------------------------------------------------------------

def test_unreachable_scan_gets_no_score_no_grade_and_unknown_wordpress(net):
    net(lambda m, u, n: _timeout())
    findings = run_scanners("s-na", TARGET, "safe-active",
                            scanner_classes=[_prober("Detector", 6), DNSLike, _prober("Plugins", 5)],
                            context=_ctx())
    scan = ScanResult(id="s-na", target_url=TARGET, status=ScanStatus.RUNNING, scan_mode="safe-active")
    complete_scan(scan, findings)
    assert scan.status == ScanStatus.COMPLETED
    assert scan.score is None
    assert scan.grade == "N/A"
    assert scan.wp_version == "Unknown" and scan.wp_version != "Not WordPress"
    assert scan.notes.startswith("Partial scan: ") and "Plugins" in scan.notes


def test_partial_scan_keeps_a_computed_score(net):
    net(lambda m, u, n: _Resp(u) if n <= 3 else _timeout())
    findings = run_scanners("s-ps", TARGET, "safe-active",
                            scanner_classes=[_prober("Detector", 3), _prober("Exposure", 20), _prober("Plugins", 5)],
                            context=_ctx())
    scan = ScanResult(id="s-ps", target_url=TARGET, status=ScanStatus.RUNNING, scan_mode="safe-active")
    complete_scan(scan, findings)
    assert scan.score is not None and scan.grade not in (None, "N/A")
    assert "Partial scan" in scan.notes and "Plugins" in scan.notes


# ---------------------------------------------------------------------------
# Persistence: asset posture, inventory, open findings
# ---------------------------------------------------------------------------

def _tenant_asset():
    repository.init_db()
    tenant = f"t-cov-{uuid.uuid4().hex[:8]}"
    repository.save_tenant(Tenant(id=tenant, name=tenant, slug=tenant))
    asset = Asset(tenant_id=tenant, canonical_url=TARGET, hostname="www.studio.example.org",
                  display_name="Studio", tags="wordpress, wp-6.4.2", wp_version="6.4.2", risk_score=42.0)
    repository.save_asset(asset)
    return tenant, asset


def _existing_findings(tenant, asset, *specs):
    """Findings stored by one earlier scan, then moved to the given lifecycle
    status: specs are (title, status, source_scanner or None)."""
    earlier = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET,
                         status=ScanStatus.COMPLETED, scan_mode="safe-active", score=42.0, grade="C")
    repository.save_scan(earlier)
    raw = [Finding(scan_id=earlier.id, category="exposure", title=title, severity=Severity.HIGH,
                   confidence=0.9, raw_data={"source_scanner": source} if source else {})
           for title, _status, source in specs]
    stored = repository.process_scan_findings(earlier.id, tenant, asset.id, raw)
    for f, (_title, status, _source) in zip(stored, specs):
        f.status = status
        repository.save_finding(f)
    return stored


def _status(finding, tenant):
    return repository.get_finding(finding.id, tenant_id=tenant).status


def _run(classes, tenant, asset):
    from scanners.orchestrator import run_scan

    with patch("scanners.base.BaseScanner.validate_target", return_value=(True, "")), \
         patch("core.scan_engine.build_scan_context", side_effect=lambda url, mode: _ctx()):
        return run_scan(TARGET, scan_mode="safe-active", scanner_classes=classes, tenant_id=tenant,
                        asset_id=asset.id, persist=True)


def test_unreachable_scan_leaves_asset_posture_and_findings_alone(net):
    tenant, asset = _tenant_asset()
    pending, legacy, still_open = _existing_findings(
        tenant, asset,
        ("Exposed debug.log", FindingStatus.VERIFICATION_PENDING.value, "Exposure"),
        ("Old backup file", FindingStatus.VERIFICATION_PENDING.value, None),
        ("XML-RPC enabled", FindingStatus.OPEN.value, "Exposure"),
    )

    net(lambda m, u, n: _timeout())
    with patch("core.technology_inventory.sync_asset_technology_inventory") as inventory:
        scan = _run([_prober("Detector", 6), _prober("Exposure", 5), DNSLike], tenant, asset)
    inventory.assert_not_called()

    stored = repository.get_scan(scan.id, tenant_id=tenant)
    assert stored.status == ScanStatus.COMPLETED
    assert stored.score is None and stored.grade == "N/A"
    assert stored.wp_version != "Not WordPress"

    after = repository.get_asset(asset.id, tenant_id=tenant)
    assert after.risk_score == 42.0
    assert after.wp_version == "6.4.2"
    assert "wordpress" in after.tags and "wp-6.4.2" in after.tags
    assert after.last_scan_id == scan.id

    assert _status(pending, tenant) == FindingStatus.VERIFICATION_PENDING.value
    assert _status(legacy, tenant) == FindingStatus.VERIFICATION_PENDING.value
    assert _status(still_open, tenant) == FindingStatus.OPEN.value


def test_repeated_unreachable_scans_keep_their_own_coverage(net, client_for):
    """The coverage finding is deduplicated across scans: its raw data must
    describe the latest scan, not the first one that reported it."""
    tenant, asset = _tenant_asset()
    target_down = [False]  # install the fake network once: the fixture undoes one install only
    net(lambda m, u, n: _timeout() if target_down[0] or n > 3 else _Resp(u))
    first = _run([_prober("Detector", 3), _prober("Exposure", 20), _prober("Plugins", 5)], tenant, asset)
    target_down[0] = True
    second = _run([_prober("Detector", 6), _prober("Exposure", 5), DNSLike], tenant, asset)
    assert repository.get_scan(first.id, tenant_id=tenant).grade != "N/A"
    info = [f for f in repository.get_findings_for_scan(second.id, tenant_id=tenant)
            if (f.raw_data or {}).get("scan_partial")]
    assert info and info[0].raw_data["coverage"] == COVERAGE_UNREACHABLE
    body = client_for(tenant).get(f"/scan/{second.id}").get_data(as_text=True)
    assert 'data-coverage="unreachable"' in body


def test_a_graded_scan_is_never_shown_as_unreachable_by_a_shared_coverage_finding():
    """An older partial scan shares its coverage finding with a later
    unreachable scan: its own grade decides, so it stays partial."""
    from core.scan_coverage import scan_coverage

    shared = Finding(category="configuration", title=PARTIAL_SCAN_TITLE_UNREACHABLE, severity=Severity.INFO,
                     confidence=0.9, raw_data={"scan_partial": True, "reason": "unreachable",
                                               "coverage": COVERAGE_UNREACHABLE, "skipped_scanners": ["X"]})
    older = ScanResult(target_url=TARGET, status=ScanStatus.COMPLETED, scan_mode="safe-active", score=67.2,
                       grade="D", notes="Partial scan: x", findings=[shared])
    newer = ScanResult(target_url=TARGET, status=ScanStatus.COMPLETED, scan_mode="safe-active", score=None,
                       grade="N/A", findings=[shared])
    assert scan_coverage(older)["state"] == COVERAGE_PARTIAL
    assert scan_coverage(newer)["state"] == COVERAGE_UNREACHABLE

    from reports.generator import _scan_unreachable, _wp_label
    older.is_wordpress, older.wp_version = True, "5.2.20"
    assert not _scan_unreachable(older)
    assert _wp_label(older, version=True) == "5.2.20"


def test_partial_scan_only_verifies_findings_of_scanners_that_completed(net):
    tenant, asset = _tenant_asset()
    from_detector, from_plugins, legacy = _existing_findings(
        tenant, asset,
        ("readme.html exposed", FindingStatus.VERIFICATION_PENDING.value, "Detector"),
        ("Vulnerable plugin", FindingStatus.VERIFICATION_PENDING.value, "Plugins"),
        ("Old backup file", FindingStatus.VERIFICATION_PENDING.value, None),
    )

    net(lambda m, u, n: _Resp(u) if n <= 3 else _timeout())
    with patch("core.technology_inventory.sync_asset_technology_inventory") as inventory:
        scan = _run([_prober("Detector", 3), _prober("Exposure", 20), _prober("Plugins", 5)], tenant, asset)
    inventory.assert_not_called()  # a partial scan must not prune the inventory

    stored = repository.get_scan(scan.id, tenant_id=tenant)
    assert stored.score is not None and stored.grade != "N/A"
    assert "Partial scan" in stored.notes

    assert _status(from_detector, tenant) == FindingStatus.VERIFIED.value
    assert _status(from_plugins, tenant) == FindingStatus.VERIFICATION_PENDING.value
    assert _status(legacy, tenant) == FindingStatus.VERIFICATION_PENDING.value


def test_complete_scan_still_verifies_fixed_findings(net):
    tenant, asset = _tenant_asset()
    (legacy,) = _existing_findings(tenant, asset, ("Old backup file", FindingStatus.VERIFICATION_PENDING.value, None))
    net(lambda m, u, n: _Resp(u))
    with patch("core.technology_inventory.sync_asset_technology_inventory") as inventory:
        _run([_prober("Detector", 3)], tenant, asset)
    inventory.assert_called_once()
    assert _status(legacy, tenant) == FindingStatus.VERIFIED.value


def test_partial_differential_does_not_call_skipped_findings_resolved():
    from core.differential import CHANGE_RESOLVED, CHANGE_UNKNOWN, compute_scan_differential

    tenant, asset = _tenant_asset()
    base = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET, status=ScanStatus.COMPLETED,
                      scan_mode="safe-active", score=40.0, grade="C")
    repository.save_scan(base)
    repository.process_scan_findings(base.id, tenant, asset.id, [
        Finding(category="plugin", title="Vulnerable plugin", severity=Severity.HIGH, confidence=0.9,
                raw_data={"source_scanner": "Plugins"}),
        Finding(category="exposure", title="readme.html exposed", severity=Severity.LOW, confidence=0.9,
                raw_data={"source_scanner": "Detector"}),
    ])
    new = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET, status=ScanStatus.COMPLETED,
                     scan_mode="safe-active", score=10.0, grade="A")
    repository.save_scan(new)
    repository.process_scan_findings(new.id, tenant, asset.id, [
        Finding(category="configuration", title=PARTIAL_SCAN_TITLE_UNREACHABLE, severity=Severity.INFO,
                confidence=0.9, raw_data={"scan_partial": True, "reason": "unreachable", "coverage": "partial",
                                          "skipped_scanners": ["Plugins"], "completed_scanners": ["Detector"]}),
    ], resolution_scope={"Detector"})
    diff = compute_scan_differential(base.id, new.id, tenant)
    states = {c.title: c.change_state for c in diff.changes}
    assert states["Vulnerable plugin"] == CHANGE_UNKNOWN
    assert states["readme.html exposed"] == CHANGE_RESOLVED


def test_triage_does_not_rescore_an_unreachable_scan():
    tenant, asset = _tenant_asset()
    scan = _unreachable_scan(tenant, asset.id)
    info = repository.get_findings_for_scan(scan.id, tenant_id=tenant)[0]
    repository.transition_finding_status(info.id, FindingStatus.FALSE_POSITIVE.value, "analyst", tenant,
                                         comment="not a vulnerability")
    stored = repository.get_scan(scan.id, tenant_id=tenant)
    assert stored.score is None and stored.grade == "N/A"


# ---------------------------------------------------------------------------
# UI, API and reports
# ---------------------------------------------------------------------------

def _unreachable_scan(tenant, asset_id=None):
    scan = ScanResult(tenant_id=tenant, asset_id=asset_id, target_url="https://down.example.org",
                      status=ScanStatus.COMPLETED, scan_mode="safe-active", score=None, grade="N/A",
                      is_wordpress=False, wp_version="Unknown",
                      notes=f"Partial scan: {PARTIAL_SCAN_TITLE_UNREACHABLE} (skipped: PluginScanner, ThemeScanner)")
    repository.save_scan(scan)
    repository.process_scan_findings(scan.id, tenant, asset_id, [
        Finding(category="configuration", title=PARTIAL_SCAN_TITLE_UNREACHABLE, severity=Severity.INFO,
                confidence=0.9, raw_data={"scan_partial": True, "reason": "unreachable",
                                          "coverage": COVERAGE_UNREACHABLE, "http_responses_received": 0,
                                          "skipped_scanners": ["PluginScanner", "ThemeScanner"],
                                          "completed_scanners": ["DNSScanner", "WhoisScanner"]}),
    ], resolution_scope=set())
    return scan


@pytest.fixture
def client_for():
    import app as flask_app_module

    app = flask_app_module.app
    app.config["TESTING"] = True

    def make(tenant):
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = "test-analyst"
            sess["username"] = "analyst"
            sess["role"] = "admin"
            sess["tenant_id"] = tenant
        return client
    return make


def test_scan_detail_shows_the_unreachable_banner(client_for):
    tenant, asset = _tenant_asset()
    scan = _unreachable_scan(tenant, asset.id)
    resp = client_for(tenant).get(f"/scan/{scan.id}")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'data-coverage="unreachable"' in body
    assert "Target unreachable: this scan could not assess the site." in body
    assert "PluginScanner" in body and "ThemeScanner" in body
    assert "grade-disc-na" in body and "Not graded" in body
    assert "Unknown" in body and "target unreachable" in body
    assert "WordPress 5" not in body and "Not detected" not in body


def test_partial_scan_lists_its_own_skipped_scanners_not_a_later_scans(client_for):
    """The coverage finding is shared between scans of the same target; the
    skipped scanners shown for a scan come from that scan's own note."""
    tenant, asset = _tenant_asset()
    later = _unreachable_scan(tenant, asset.id)
    assert later.grade == "N/A"
    scan = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET, status=ScanStatus.COMPLETED,
                      scan_mode="safe-active", score=67.2, grade="D",
                      notes="Partial scan: Target Unreachable or Rate-Limited During Scan")
    repository.save_scan(scan)
    shared = [f for f in repository.get_scan(later.id, tenant_id=tenant).findings
              if (f.raw_data or {}).get("scan_partial")]
    from core.scan_coverage import scan_coverage
    loaded = repository.get_scan(scan.id, tenant_id=tenant)
    info = scan_coverage(loaded, shared)
    assert info["state"] == "partial"
    assert info["skipped_scanners"] == []


def test_scan_detail_shows_the_partial_banner(client_for):
    tenant, asset = _tenant_asset()
    scan = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET, status=ScanStatus.COMPLETED,
                      scan_mode="safe-active", score=30.0, grade="B",
                      notes="Partial scan: Scan Partially Completed: Time Limit Reached (skipped: PluginScanner)")
    repository.save_scan(scan)
    repository.process_scan_findings(scan.id, tenant, asset.id, [
        Finding(category="configuration", title="Scan Partially Completed: Time Limit Reached",
                severity=Severity.INFO, confidence=0.9,
                raw_data={"scan_partial": True, "reason": "deadline", "coverage": COVERAGE_PARTIAL,
                          "skipped_scanners": ["PluginScanner"], "completed_scanners": ["WPDetector"]}),
    ], resolution_scope={"WPDetector"})
    body = client_for(tenant).get(f"/scan/{scan.id}").get_data(as_text=True)
    assert 'data-coverage="partial"' in body
    assert "Partial scan: results are incomplete." in body and "time limit" in body
    assert "PluginScanner" in body


def test_complete_scan_has_no_banner(client_for):
    tenant, asset = _tenant_asset()
    scan = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET, status=ScanStatus.COMPLETED,
                      scan_mode="passive", score=8.7, grade="A+")
    repository.save_scan(scan)
    body = client_for(tenant).get(f"/scan/{scan.id}").get_data(as_text=True)
    assert "scan-coverage-banner" not in body


def test_history_and_dashboard_render_na_with_a_neutral_badge(client_for):
    tenant, asset = _tenant_asset()
    _unreachable_scan(tenant, asset.id)
    good = ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET, status=ScanStatus.COMPLETED,
                      scan_mode="passive", score=20.0, grade="A")
    repository.save_scan(good)
    client = client_for(tenant)
    for path in ("/scans", "/"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        body = resp.get_data(as_text=True)
        assert 'class="badge badge-na"' in body, path
        assert "N/A (None)" not in body, path


def test_dashboard_average_excludes_unreachable_scans(client_for):
    tenant, asset = _tenant_asset()
    _unreachable_scan(tenant, asset.id)
    for score in (20.0, 40.0):
        repository.save_scan(ScanResult(tenant_id=tenant, asset_id=asset.id, target_url=TARGET,
                                        status=ScanStatus.COMPLETED, scan_mode="passive", score=score, grade="B"))
    import app as flask_app_module

    captured = {}
    real = flask_app_module.app.jinja_env

    def spy(template, **ctx):
        captured.update(ctx)
        return real.get_template(template).render(**ctx)
    with patch("routes.dashboards.render_template", side_effect=spy):
        client_for(tenant).get("/")
    assert captured["avg_score"] == 30.0


def test_grade_badge_filter():
    from app import grade_badge

    assert grade_badge("N/A") == "badge-na"
    assert grade_badge(None) == "badge-na"
    assert grade_badge("A+") == "badge-success"
    assert grade_badge("D") == "badge-high"
    assert grade_badge("F") == "badge-critical"


def test_api_and_reports_handle_an_unreachable_scan():
    import json

    from reports.generator import generate_excel_report, generate_html_report, generate_json_report
    from routes.common import _serialize_scan_for_api

    tenant, asset = _tenant_asset()
    scan = _unreachable_scan(tenant, asset.id)
    stored = repository.get_scan(scan.id, tenant_id=tenant)
    findings = repository.get_findings_for_scan(scan.id, tenant_id=tenant)
    stored.findings = findings

    payload = _serialize_scan_for_api(stored, findings)
    assert payload["score"] is None and payload["grade"] == "N/A"
    assert payload["coverage"] == COVERAGE_UNREACHABLE
    json.dumps(payload)

    html = generate_html_report(stored)
    assert "TARGET UNREACHABLE" in html
    assert "Not WordPress" not in html
    assert "#10b981\">N/A" not in html  # N/A score is never painted green
    data = json.loads(generate_json_report(stored))
    assert data["score"] is None and data["grade"] == "N/A"
    assert generate_excel_report(stored)


def test_tests_do_not_use_the_working_database():
    import os

    import config

    working = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "wsa.db")
    assert os.path.abspath(config.DATABASE_PATH) != os.path.abspath(working)


def test_plugins_found_prove_wordpress_even_without_the_detector():
    from core.scan_pipeline import resolve_wordpress_metadata
    plugin = Finding(category="plugins", title="Plugin Detected: polylang", severity=Severity.INFO,
                     confidence=0.9, raw_data={"type": "plugin", "slug": "polylang", "version": None})
    meta = resolve_wordpress_metadata([plugin])
    assert meta["is_wordpress"] is True and meta["version"] == "Unknown"


def test_detector_timeout_is_unknown_not_not_wordpress():
    from core.scan_pipeline import resolve_wordpress_metadata
    partial = Finding(category="configuration", title="Target Unreachable or Rate-Limited During Scan",
                      severity=Severity.INFO, confidence=0.9,
                      raw_data={"scan_partial": True, "reason": "network_errors",
                                "failed_scanners": ["WordPressDetector"],
                                "completed_scanners": ["HeadersScanner", "TLSScanner"]})
    meta = resolve_wordpress_metadata([partial])
    assert meta["is_wordpress"] is False and meta["version"] == "Unknown"
    # A complete scan without WordPress evidence still says so.
    assert resolve_wordpress_metadata([])["version"] == "Not WordPress"
