"""Shared scan context (homepage fetched once) and the optional parallel
scanner pool in core.scan_engine.run_scanners. No network: requests are faked.
"""
import threading
import time
from unittest.mock import patch

import pytest

from core.models import Finding, Severity
from core.scan_engine import MAX_SCANNER_CONCURRENCY, ScanCancelled, run_scanners, scanner_concurrency
from scanners.base import BaseScanner
from scanners.scan_context import ScanContext


class _Resp:
    def __init__(self, url):
        self.url = url
        self.status_code = 200
        self.headers = {"Server": "nginx"}
        self.text = "<html>home</html>"


def _fake_request_factory(calls, lock=None, delay=0.0):
    def _fake(self, method, url, **kwargs):
        if delay:
            time.sleep(delay)
        if lock:
            with lock:
                calls.append((type(self).__name__, method, url, tuple(sorted(kwargs))))
        else:
            calls.append((type(self).__name__, method, url, tuple(sorted(kwargs))))
        return _Resp(url)
    return _fake


def _homepage_scanner(name, extra_get=None):
    def scan(self):
        resp = self._get(self.target_url)
        if extra_get:
            self._get(self.target_url + extra_get)
        return [Finding(category="t", title=f"{name}:{resp.status_code if resp else 'none'}",
                        severity=Severity.INFO, confidence=1.0)]
    return type(name, (BaseScanner,), {"scan": scan})


def test_homepage_is_fetched_once_per_scan():
    calls = []
    scanners = [_homepage_scanner(f"S{i}") for i in range(5)]
    with patch.object(BaseScanner, "_safe_request", _fake_request_factory(calls)):
        findings = run_scanners("scan-ctx", "https://wp.example.org/", "passive", scanner_classes=scanners)
    assert [f.title for f in findings] == [f"S{i}:200" for i in range(5)]
    assert [c[2] for c in calls] == ["https://wp.example.org"]


def test_only_plain_gets_of_the_root_are_shared():
    calls = []
    scanners = [_homepage_scanner("A", extra_get="/wp-login.php"), _homepage_scanner("B", extra_get="/wp-login.php")]

    def scan_with_headers(self):
        self._get(self.target_url, headers={"X-Probe": "1"})
        return []
    scanners.append(type("C", (BaseScanner,), {"scan": scan_with_headers}))
    with patch.object(BaseScanner, "_safe_request", _fake_request_factory(calls)):
        run_scanners("scan-ctx2", "https://wp.example.org", "passive", scanner_classes=scanners)
    urls = [c[2] for c in calls]
    assert urls.count("https://wp.example.org") == 2  # shared plain GET + the one with custom headers
    assert urls.count("https://wp.example.org/wp-login.php") == 2  # non-root paths are never shared


def test_failed_fetch_is_not_cached():
    ctx = ScanContext("https://wp.example.org")
    attempts = []
    assert ctx.get("https://wp.example.org", lambda: attempts.append(1)) is None
    assert ctx.get("https://wp.example.org/", lambda: attempts.append(1) or "ok") == "ok"
    assert ctx.get("https://WP.example.org", lambda: "never") == "ok"
    assert len(attempts) == 2 and ctx.hits == 1


def test_context_concurrent_requests_fetch_once():
    ctx = ScanContext("https://wp.example.org")
    fetches = []

    def slow():
        time.sleep(0.05)
        fetches.append(1)
        return "page"
    results = []
    threads = [threading.Thread(target=lambda: results.append(ctx.get("https://wp.example.org", slow)))
               for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == ["page"] * 6 and len(fetches) == 1


@pytest.mark.parametrize("raw,expected", [(None, 1), ("abc", 1), ("0", 1), ("3", 3), ("99", MAX_SCANNER_CONCURRENCY)])
def test_scanner_concurrency_env(monkeypatch, raw, expected):
    if raw is None:
        monkeypatch.delenv("WSA_SCANNER_CONCURRENCY", raising=False)
    else:
        monkeypatch.setenv("WSA_SCANNER_CONCURRENCY", raw)
    assert scanner_concurrency() == expected


def _sleepy(name, delay):
    def scan(self):
        time.sleep(delay)
        return [Finding(category="t", title=name, severity=Severity.INFO, confidence=1.0)]
    return type(name, (BaseScanner,), {"scan": scan})


def test_parallel_run_keeps_profile_order_and_step_order():
    steps = []
    classes = [_sleepy("Detector", 0), _sleepy("Slow", 0.12), _sleepy("Fast", 0.0), _sleepy("Mid", 0.05)]
    with patch.object(BaseScanner, "_safe_request", _fake_request_factory([])):
        findings = run_scanners("scan-par", "https://wp.example.org", "passive", scanner_classes=classes,
                                concurrency=3, on_step=lambda i, n, name: steps.append((i, n, name)))
    assert [f.title for f in findings] == ["Detector", "Slow", "Fast", "Mid"]
    assert steps == [(1, 4, "Detector"), (2, 4, "Slow"), (3, 4, "Fast"), (4, 4, "Mid")]
    assert all(f.scan_id == "scan-par" for f in findings)


def test_parallel_run_actually_overlaps_io():
    classes = [_sleepy("Detector", 0)] + [_sleepy(f"S{i}", 0.15) for i in range(3)]
    start = time.monotonic()
    run_scanners("scan-par2", "https://wp.example.org", "passive", scanner_classes=classes, concurrency=3)
    assert time.monotonic() - start < 0.4  # sequential would take >= 0.45s


def test_detector_runs_alone_before_the_pool():
    seen = {}

    def detector_scan(self):
        time.sleep(0.05)
        seen["detector_done"] = time.monotonic()
        return [Finding(category="wp", title="wp", severity=Severity.INFO, confidence=1.0,
                        raw_data={"is_wordpress": True, "version": "6.5"})]

    def later_scan(self):
        seen.setdefault("later_start", time.monotonic())
        return []
    classes = [type("Det", (BaseScanner,), {"scan": detector_scan}),
               type("L1", (BaseScanner,), {"scan": later_scan}),
               type("L2", (BaseScanner,), {"scan": later_scan})]
    run_scanners("scan-det", "https://wp.example.org", "passive", scanner_classes=classes, concurrency=4)
    assert seen["later_start"] >= seen["detector_done"]


def test_parallel_scanner_error_becomes_info_finding():
    def boom(self):
        raise RuntimeError("kaputt")
    classes = [_sleepy("Detector", 0), type("Boom", (BaseScanner,), {"scan": boom}), _sleepy("After", 0)]
    findings = run_scanners("scan-err", "https://wp.example.org", "passive", scanner_classes=classes, concurrency=2)
    assert [f.title for f in findings] == ["Detector", "Scanner Error: Boom", "After"]


def test_parallel_cancellation_stops_submitting_scanners():
    started = []

    def make(name):
        def scan(self):
            started.append(name)
            time.sleep(0.02)
            return []
        return type(name, (BaseScanner,), {"scan": scan})
    classes = [make(f"S{i}") for i in range(8)]

    def on_step(i, n, name):
        if i == 4:
            raise ScanCancelled("cancelled by user")
    with pytest.raises(ScanCancelled):
        run_scanners("scan-cancel", "https://wp.example.org", "passive", scanner_classes=classes,
                     concurrency=2, on_step=on_step)
    assert "S3" not in started and "S7" not in started
    assert started[0] == "S0"
