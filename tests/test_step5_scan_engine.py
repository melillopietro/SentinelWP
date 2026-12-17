"""Step 5 regressions: one scan execution engine for every runner.

- WordPress metadata is resolved once: wordpress_* and wp_* always agree and
  keep the detector's source and confidence;
- the async runner never leaves a scan RUNNING, honours cancellation, frees
  its in-memory progress entry and runs finding lifecycle processing;
- Celery soft time limits and cancellations stop the scan instead of being
  recorded as a scanner error;
- new HIGH/CRITICAL findings are notified;
- stale local scans are failed by the scheduler.
"""
from unittest.mock import MagicMock, patch

import pytest

from core.models import Finding, Integration, ScanResult, ScanStatus, Severity


def _detector(version="6.8.2", source="meta_generator", confidence="high"):
    return Finding(
        category="information_disclosure",
        title="WordPress CMS Detected",
        severity=Severity.INFO,
        raw_data={
            "is_wordpress": True,
            "wp_confidence": 0.9,
            "version": version,
            "version_source": source,
            "version_confidence": confidence,
        },
    )


# ---------------------------------------------------------------------------
# WordPress metadata
# ---------------------------------------------------------------------------

def test_metadata_families_agree_and_keep_source():
    from core.scan_pipeline import finalize_scan_findings

    scan = ScanResult(target_url="https://wp.test")
    plugin = Finding(category="plugins", title="Plugin", raw_data={"slug": "akismet", "version": "5.3"})
    with patch("core.scan_pipeline.apply_vulnerability_intelligence", side_effect=lambda f, *_, **__: f), \
         patch("core.scan_pipeline.add_core_maintenance_findings", side_effect=lambda f, *_: f):
        finalize_scan_findings([plugin, _detector()], scan)

    assert scan.wp_version == scan.wordpress_version == "6.8.2"
    assert scan.wp_version_source == scan.wordpress_version_source == "meta_generator"
    assert scan.wp_version_confidence == scan.wordpress_version_confidence == "high"
    assert scan.is_wordpress is True and scan.wordpress_detected is True


def test_metadata_without_detector_version_is_unknown():
    from core.scan_pipeline import resolve_wordpress_metadata

    meta = resolve_wordpress_metadata([
        _detector(version=None, source=None, confidence=None),
        Finding(category="themes", title="Theme", raw_data={"is_wordpress": True, "version": "1.1"}),
    ])
    assert meta == {"is_wordpress": True, "version": "Unknown", "source": None, "confidence": None}


# ---------------------------------------------------------------------------
# run_scanners
# ---------------------------------------------------------------------------

class _Boom:
    __name__ = "Boom"

    def __init__(self, exc):
        self.exc = exc

    def __call__(self, url):
        scanner = MagicMock()
        scanner.scan.side_effect = self.exc
        return scanner


def test_scanner_error_becomes_finding():
    from core.scan_engine import run_scanners

    findings = run_scanners("s1", "https://wp.test", "passive", scanner_classes=[_Boom(ValueError("x"))])
    assert [f.title for f in findings] == ["Scanner Error: Boom"]


def test_soft_time_limit_is_not_swallowed():
    from celery.exceptions import SoftTimeLimitExceeded

    from core.scan_engine import run_scanners

    with pytest.raises(SoftTimeLimitExceeded):
        run_scanners("s1", "https://wp.test", "passive", scanner_classes=[_Boom(SoftTimeLimitExceeded())])


def test_on_step_cancellation_stops_before_next_scanner():
    from core.scan_engine import ScanCancelled, run_scanners

    second = MagicMock(__name__="Second")

    def on_step(idx, total, name):
        if idx == 2:
            raise ScanCancelled("stop")

    first = MagicMock(__name__="First")
    first.return_value.scan.return_value = []
    with pytest.raises(ScanCancelled):
        run_scanners("s1", "https://wp.test", "passive", scanner_classes=[first, second], on_step=on_step)
    second.assert_not_called()


def test_scan_cancelled_is_an_interrupted_error():
    """The Celery task's cancellation handler catches InterruptedError."""
    from core.scan_engine import ScanCancelled

    assert issubclass(ScanCancelled, InterruptedError)


# ---------------------------------------------------------------------------
# Async runner
# ---------------------------------------------------------------------------

@pytest.fixture
def async_repo():
    repo = MagicMock()
    scan = ScanResult(id="scan-a", target_url="https://wp.test", status=ScanStatus.RUNNING, tenant_id="t1")
    repo.get_scan.return_value = scan
    job = MagicMock(id="job-a", status="running")
    repo.get_scan_job_by_scan_id.return_value = job
    repo.process_scan_findings.side_effect = lambda **kw: kw["raw_findings"]
    repo.list_integrations.return_value = []
    with patch("scanners.async_runner.repository", repo), patch("core.scan_engine.repository", repo):
        yield repo, scan, job


def _run_async(scanner_classes):
    from scanners import async_runner

    with patch("scanners.async_runner.SCAN_PROFILES", {"passive": scanner_classes}):
        async_runner._execute_async_scan("scan-a", "https://wp.test", "user", "passive")
    return async_runner


def _scanner_returning(findings):
    cls = MagicMock(__name__="Fake")
    cls.return_value.scan.return_value = findings
    return cls


def test_async_scan_runs_finding_lifecycle(async_repo):
    repo, scan, _ = async_repo
    runner = _run_async([_scanner_returning([_detector()])])

    assert repo.process_scan_findings.called
    assert scan.status == ScanStatus.COMPLETED
    assert scan.wordpress_version_source == "meta_generator"
    assert "scan-a" not in runner._scan_progress


def test_async_failure_marks_scan_failed_and_clears_progress(async_repo):
    repo, scan, _ = async_repo
    with patch("core.scan_engine.complete_scan", side_effect=RuntimeError("db down")):
        runner = _run_async([_scanner_returning([])])

    assert scan.status == ScanStatus.FAILED
    assert "db down" in scan.notes
    repo.mark_scan_job_status.assert_any_call("job-a", "failed", error_code="SCAN_EXECUTION_ERROR",
                                              error_message=scan.notes)
    assert "scan-a" not in runner._scan_progress


def test_async_cancellation_is_not_overwritten(async_repo):
    repo, scan, job = async_repo
    job.status = "cancelled"
    _run_async([_scanner_returning([])])

    repo.process_scan_findings.assert_not_called()
    assert scan.status == ScanStatus.RUNNING  # left to the cancel endpoint, never COMPLETED


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------

def test_new_high_findings_are_notified():
    from core.scan_engine import notify_scan_findings

    scan = ScanResult(id="scan-n", target_url="https://wp.test", tenant_id="t1")
    new_high = Finding(title="new", severity=Severity.HIGH, first_scan_id="scan-n")
    old_high = Finding(title="old", severity=Severity.HIGH, first_scan_id="earlier")
    new_info = Finding(title="info", severity=Severity.INFO, first_scan_id="scan-n")
    scan.findings = [new_high, old_high, new_info]

    repo = MagicMock()
    repo.list_integrations.return_value = [
        Integration(tenant_id="t1", type="webhook", name="hook", enabled=True),
        Integration(tenant_id="t1", type="jira", name="jira", enabled=True),
    ]
    with patch("core.scan_engine.repository", repo), \
         patch("core.notifications.dispatch_finding_notification") as dispatch:
        assert notify_scan_findings(scan) == 1

    event, finding, integrations = dispatch.call_args.args
    assert event == "finding.created"
    assert finding is new_high
    assert [i.type for i in integrations] == ["webhook"]


# ---------------------------------------------------------------------------
# Celery wiring and stale recovery
# ---------------------------------------------------------------------------

def test_orchestrator_forwards_scan_id_and_progress_callback():
    from scanners.orchestrator import ScanOrchestrator

    callback = MagicMock()
    with patch("scanners.orchestrator.run_scan") as run_scan:
        ScanOrchestrator("https://wp.test", scan_id="scan-c").run(on_step=callback)
    kwargs = run_scan.call_args.kwargs
    assert kwargs["scan_id"] == "scan-c"
    assert kwargs["on_step"] is callback


def test_run_scan_uses_given_scan_id_for_findings():
    from scanners.orchestrator import run_scan

    with patch("scanners.orchestrator.BaseScanner.validate_target", return_value=(True, "")):
        scan = run_scan("https://wp.test", scanner_classes=[_scanner_returning([_detector()])],
                        persist=False, scan_id="scan-fixed")
    assert scan.id == "scan-fixed"
    assert all(f.scan_id == "scan-fixed" for f in scan.findings)


def test_stale_local_scans_are_failed():
    from core.scan_engine import recover_stale_local_scans

    scan = ScanResult(id="scan-s", target_url="https://wp.test", status=ScanStatus.RUNNING, tenant_id="t1")
    repo = MagicMock()
    repo.find_stale_scan_jobs.return_value = [MagicMock(id="job-s", scan_id="scan-s", tenant_id="t1")]
    repo.get_scan.return_value = scan
    with patch("core.scan_engine.repository", repo):
        assert recover_stale_local_scans() == 1
    assert scan.status == ScanStatus.FAILED
    assert repo.mark_scan_job_status.call_args.args[:2] == ("job-s", "failed")


def test_empty_scanner_list_runs_nothing():
    """An explicit empty list must not fall back to the full profile."""
    from core.scan_engine import run_scanners

    with patch("scanners.orchestrator.prepare_scanner") as prepare:
        assert run_scanners("s1", "https://wp.test", "passive", scanner_classes=[]) == []
    prepare.assert_not_called()
