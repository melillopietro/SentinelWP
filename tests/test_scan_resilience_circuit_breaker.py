"""Scan resilience against targets that stop answering (WAF / firewall drops),
rate limiting and slow targets: per-scan circuit breaker, (connect, read)
timeouts, global scan deadline, pacing, request budget, no redundant probes
and no InsecureRequestWarning flood.

No network: requests.Session is faked, target URL validation is stubbed, and
the deadline uses a fake clock, so every test finishes in well under a second.
"""
import time
import warnings
from unittest.mock import patch

import pytest
import requests

import config
from core.models import Finding, ScanStatus, Severity
from core.scan_engine import (
    PARTIAL_SCAN_TITLE_DEADLINE,
    PARTIAL_SCAN_TITLE_UNREACHABLE,
    build_scan_context,
    run_scanners,
)
from scanners.base import BaseScanner
from scanners.scan_context import BREAKER_RATE_LIMITED, BREAKER_UNREACHABLE, ScanContext
from scanners.theme_scanner import DEFAULT_THEMES, ThemeScanner

TARGET = "https://www.studio.example.org"


class _Resp:
    def __init__(self, url, status=200, headers=None, text="<html>ok</html>"):
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.text = text
        self.is_redirect = False

    def close(self):
        pass


class FakeNet:
    """Stands in for requests.Session.{get,head,post,request}."""

    def __init__(self, behaviour):
        self.behaviour = behaviour  # (method, url, n) -> _Resp or exception
        self.calls = []

    def __call__(self, method):
        def _send(session, url, **kwargs):
            self.calls.append((method, url, kwargs.get("timeout")))
            outcome = self.behaviour(method, url, len(self.calls))
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        return _send


@pytest.fixture
def net():
    holder = {}

    def install(behaviour):
        for p in holder.pop("patches", []):  # installed twice: undo the first one
            p.stop()
        fake = FakeNet(behaviour)
        patches = [
            patch("scanners.base.is_safe_target_url", return_value=(True, "")),
            patch.object(requests.Session, "get", fake("GET")),
            patch.object(requests.Session, "head", fake("HEAD")),
            patch.object(requests.Session, "post", fake("POST")),
        ]
        for p in patches:
            p.start()
        holder["patches"] = patches
        return fake

    yield install
    for p in holder.get("patches", []):
        p.stop()


def _timeout(*_):
    return requests.exceptions.ConnectTimeout("Connection to target timed out. (connect timeout=5)")


def _prober(name, paths=30, requires_target=True):
    """A scanner probing many paths on the target, like Exposure/Plugin scanners."""
    def scan(self):
        for i in range(paths):
            self._get(f"{self.target_url}/probe-{name}-{i}")
        return [Finding(category="t", title=f"{name} done", severity=Severity.INFO, confidence=1.0)]
    return type(name, (BaseScanner,), {"scan": scan, "REQUIRES_TARGET": requires_target})


def _ctx(**kw):
    kw.setdefault("max_consecutive_failures", 5)
    kw.setdefault("max_consecutive_rate_limits", 5)
    return ScanContext(TARGET, **kw)


# ---------------------------------------------------------------------------
# 1. Circuit breaker
# ---------------------------------------------------------------------------

def test_breaker_opens_after_n_timeouts_and_the_scan_ends_fast(net):
    fake = net(lambda m, u, n: _timeout())
    third_party = type("DNSLike", (BaseScanner,), {
        "REQUIRES_TARGET": False,
        "scan": lambda self: [Finding(category="dns", title="dns ran", severity=Severity.INFO, confidence=1.0)],
    })
    classes = [_prober("Detector", 3), _prober("Exposure", 60), _prober("Plugins", 60),
               _prober("Themes", 13), third_party, _prober("Artifacts", 20)]
    started = time.monotonic()
    findings = run_scanners("s-ff", TARGET, "safe-active", scanner_classes=classes, context=_ctx())
    elapsed = time.monotonic() - started

    assert elapsed < 1.0
    # Exactly N requests reached the network: 3 from Detector, 2 from Exposure.
    assert len(fake.calls) == 5
    titles = [f.title for f in findings]
    assert "dns ran" in titles                    # target-independent scanner still runs
    assert "Plugins done" not in titles and "Themes done" not in titles
    info = [f for f in findings if f.title == PARTIAL_SCAN_TITLE_UNREACHABLE]
    assert len(info) == 1
    f = info[0]
    assert f.severity == Severity.INFO and f.category == "configuration" and f.confidence == 0.9
    assert f.raw_data["reason"] == BREAKER_UNREACHABLE
    assert f.raw_data["skipped_scanners"] == ["Plugins", "Themes", "Artifacts"]
    assert f.raw_data["breaker_detail"]["scanner"] == "Exposure"
    assert "/probe-Exposure-1" in f.description and "ConnectTimeout" in f.description


def test_any_http_response_resets_the_failure_count(net):
    # timeout, timeout, 404, timeout, timeout, 200, ... never 3 in a row
    def behaviour(method, url, n):
        return _Resp(url, status=404 if n % 3 == 0 else 200) if n % 3 == 0 else _timeout()
    fake = net(behaviour)
    ctx = _ctx(max_consecutive_failures=3)
    findings = run_scanners("s-reset", TARGET, "safe-active", scanner_classes=[_prober("A", 30)], context=ctx)
    assert len(fake.calls) == 30
    assert not ctx.breaker_open
    assert ctx.consecutive_failures in (0, 1, 2)
    # The breaker stays closed, but the failed requests make the results partial.
    assert [f.title for f in findings] == ["A done", PARTIAL_SCAN_TITLE_UNREACHABLE]
    assert findings[1].raw_data["reason"] == "network_errors"


def test_breaker_only_counts_failures_to_the_target_host(net):
    def behaviour(method, url, n):
        return _timeout() if "dns.google" in url else _Resp(url)
    net(behaviour)
    ctx = _ctx(max_consecutive_failures=2)

    def scan(self):
        for _ in range(5):
            self._get("https://dns.google/resolve?name=x&type=TXT", timeout=5, verify=True)
        self._get(f"{self.target_url}/")
        return []
    cls = type("Mixed", (BaseScanner,), {"scan": scan})
    run_scanners("s-host", TARGET, "passive", scanner_classes=[cls], context=ctx)
    assert not ctx.breaker_open
    assert ctx.is_target_url("https://studio.example.org/x")      # www and bare host are one site
    assert not ctx.is_target_url("https://dns.google/resolve")


def test_open_breaker_skips_requests_without_touching_the_network(net):
    fake = net(lambda m, u, n: _Resp(u))
    ctx = _ctx()
    ctx.breaker_reason = BREAKER_UNREACHABLE
    scanner = _prober("X", 10)(TARGET)
    scanner.context = ctx
    assert scanner._get(f"{TARGET}/a") is None
    assert scanner._head(f"{TARGET}/b") is None
    assert scanner._post(f"{TARGET}/c", data={}) is None
    assert fake.calls == []
    assert ctx.skipped_requests == 3


def test_body_read_timeout_counts_as_a_failure(net):
    class _Stream(requests.Response):
        def iter_content(self, chunk_size=1, decode_unicode=False):
            raise requests.exceptions.ReadTimeout("read timed out")

    def behaviour(method, url, n):
        r = _Stream()
        r.status_code = 200
        r.url = url
        return r
    net(behaviour)
    ctx = _ctx(max_consecutive_failures=2)
    scanner = _prober("X", 1)(TARGET)
    scanner.context = ctx
    assert scanner._get(f"{TARGET}/a") is None
    assert scanner._get(f"{TARGET}/b") is None
    assert ctx.breaker_open


def test_partial_scan_is_noted_on_the_completed_scan(net):
    from core.scan_engine import complete_scan
    from core.models import ScanResult

    net(lambda m, u, n: _timeout())
    findings = run_scanners("s-note", TARGET, "safe-active", scanner_classes=[_prober("A", 10)], context=_ctx())
    scan = ScanResult(id="s-note", target_url=TARGET, status=ScanStatus.RUNNING, scan_mode="safe-active")
    with patch("core.scan_pipeline.finalize_and_score_scan",
               side_effect=lambda fs, s: setattr(s, "findings", list(fs))):
        complete_scan(scan, findings)
    assert scan.status == ScanStatus.COMPLETED
    assert scan.notes.startswith("Partial scan: ") and PARTIAL_SCAN_TITLE_UNREACHABLE in scan.notes


def test_parallel_engine_also_skips_after_the_breaker_opens(net):
    fake = net(lambda m, u, n: _timeout())
    classes = [_prober(f"P{i}", 20) for i in range(6)]
    findings = run_scanners("s-par", TARGET, "safe-active", scanner_classes=classes,
                            concurrency=3, context=_ctx())
    # A scanner already running may race one more request past the threshold.
    assert len(fake.calls) <= 5 + 3
    assert any(f.title == PARTIAL_SCAN_TITLE_UNREACHABLE for f in findings)


# ---------------------------------------------------------------------------
# 2. Rate limiting (429)
# ---------------------------------------------------------------------------

def test_429_honours_a_capped_retry_after_then_opens_the_breaker(net):
    fake = net(lambda m, u, n: _Resp(u, status=429, headers={"Retry-After": "120"}))
    waits = []
    clock = [0.0]

    def fake_sleep(s):
        waits.append(round(s, 3))
        clock[0] += s
    ctx = _ctx(max_consecutive_rate_limits=3, retry_after_cap=3.0, clock=lambda: clock[0], sleep=fake_sleep)
    findings = run_scanners("s-429", TARGET, "safe-active", scanner_classes=[_prober("A", 30)], context=ctx)
    assert len(fake.calls) == 3
    assert waits == [3.0, 3.0]          # Retry-After: 120 capped at 3 s
    assert ctx.breaker_reason == BREAKER_RATE_LIMITED
    f = next(f for f in findings if f.title == PARTIAL_SCAN_TITLE_UNREACHABLE)
    assert "429" in f.description and f.raw_data["reason"] == BREAKER_RATE_LIMITED


def test_a_non_429_answer_resets_the_rate_limit_count():
    ctx = _ctx(max_consecutive_rate_limits=2, sleep=lambda s: None)
    ctx.record_response(429, {})
    ctx.record_response(200, {})
    ctx.record_response(429, {})
    assert not ctx.breaker_open


# ---------------------------------------------------------------------------
# 3. Timeouts, deadline, pacing, budget
# ---------------------------------------------------------------------------

def test_requests_use_separate_connect_and_read_timeouts(net):
    fake = net(lambda m, u, n: _Resp(u))
    scanner = _prober("X", 1)(TARGET)
    scanner._get(f"{TARGET}/a")
    scanner._get("https://dns.google/resolve", timeout=5)
    assert fake.calls[0][2] == config.SCANNER_TIMEOUT == (config.CONNECT_TIMEOUT, config.READ_TIMEOUT)
    assert fake.calls[1][2] == 5


@pytest.mark.parametrize("env, expected", [
    ({}, None), ({"WSA_REQUEST_TIMEOUT": "15"}, 15.0), ({"WSA_REQUEST_TIMEOUT": "abc"}, None),
])
def test_legacy_request_timeout_still_applies(monkeypatch, env, expected):
    monkeypatch.delenv("WSA_REQUEST_TIMEOUT", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert config._legacy_request_timeout() == expected


def test_resilience_settings_from_the_environment(monkeypatch):
    monkeypatch.delenv("WSA_SCAN_MAX_DURATION_SECONDS", raising=False)
    assert config.scan_max_duration_seconds("passive") == 180
    assert config.scan_max_duration_seconds("safe-active") == 300
    monkeypatch.setenv("WSA_SCAN_MAX_DURATION_SECONDS", "42")
    assert config.scan_max_duration_seconds("safe-active") == 42
    monkeypatch.setenv("WSA_SCAN_MAX_CONSECUTIVE_TIMEOUTS", "7")
    monkeypatch.setenv("WSA_PROBE_DELAY_MS", "120")
    active = build_scan_context(TARGET, "safe-active")
    passive = build_scan_context(TARGET, "passive")
    assert active.max_consecutive_failures == 7 and active.max_duration == 42
    assert active.probe_delay == pytest.approx(0.12)
    assert passive.probe_delay == 0.0     # passive scans are not paced


def test_deadline_stops_the_scan_and_keeps_partial_findings(net):
    net(lambda m, u, n: _Resp(u))
    clock = [0.0]
    ctx = _ctx(max_duration=300, clock=lambda: clock[0])

    def slow(self):
        self._get(f"{self.target_url}/slow")
        clock[0] += 301          # this scanner used up the scan's time budget
        return [Finding(category="t", title="slow found", severity=Severity.HIGH, confidence=1.0)]
    classes = [type("Slow", (BaseScanner,), {"scan": slow}), _prober("Later", 5),
               type("DNSLike", (BaseScanner,), {"REQUIRES_TARGET": False, "scan": lambda self: []})]
    findings = run_scanners("s-dl", TARGET, "safe-active", scanner_classes=classes, context=ctx)
    titles = [f.title for f in findings]
    assert "slow found" in titles and "Later done" not in titles
    dl = next(f for f in findings if f.title == PARTIAL_SCAN_TITLE_DEADLINE)
    assert dl.severity == Severity.INFO and dl.raw_data["skipped_scanners"] == ["Later", "DNSLike"]


def test_deadline_hit_mid_scanner_makes_its_remaining_requests_return_at_once(net):
    fake = net(lambda m, u, n: _Resp(u))
    clock = [0.0]
    ctx = _ctx(max_duration=10, clock=lambda: clock[0])
    scanner = _prober("X", 1)(TARGET)
    scanner.context = ctx
    assert scanner._get(f"{TARGET}/a") is not None
    clock[0] = 11
    assert all(scanner._get(f"{TARGET}/p{i}") is None for i in range(50))
    assert len(fake.calls) == 1


def test_deadline_scan_is_persisted_completed_not_running(net):
    from core import repository
    from scanners.orchestrator import run_scan

    repository.init_db()
    net(lambda m, u, n: _Resp(u))
    clock = [0.0]

    def slow(self):
        clock[0] += 1000
        return [Finding(category="exposure", title="Found before the limit", severity=Severity.MEDIUM,
                        confidence=0.9)]
    classes = [type("Slow", (BaseScanner,), {"scan": slow}), _prober("Never", 3)]
    with patch("core.scan_engine.build_scan_context",
               side_effect=lambda url, mode: ScanContext(url, max_duration=300, clock=lambda: clock[0])), \
         patch("scanners.base.BaseScanner.validate_target", return_value=(True, "")):
        scan = run_scan(TARGET, scan_mode="safe-active", scanner_classes=classes,
                        tenant_id="default-tenant", persist=True)
    stored = repository.get_scan(scan.id)
    assert stored.status == ScanStatus.COMPLETED
    titles = {f.title for f in repository.get_findings_for_scan(scan.id)}
    assert "Found before the limit" in titles and PARTIAL_SCAN_TITLE_DEADLINE in titles
    assert "Partial scan" in (stored.notes or "")


def test_pacing_spaces_requests_to_the_target_only(net):
    net(lambda m, u, n: _Resp(u))
    clock = [0.0]
    waits = []

    def fake_sleep(s):
        waits.append(round(s, 3))
        clock[0] += s
    ctx = _ctx(probe_delay=0.1, clock=lambda: clock[0], sleep=fake_sleep)
    scanner = _prober("X", 1)(TARGET)
    scanner.context = ctx
    for i in range(4):
        scanner._get(f"{TARGET}/p{i}")
    scanner._get("https://dns.google/resolve", timeout=5)
    assert waits == [0.1, 0.1, 0.1]       # first request immediate, third party not paced


def test_request_budget_per_scanner(net, monkeypatch):
    monkeypatch.setenv("WSA_SCANNER_MAX_REQUESTS", "4")
    fake = net(lambda m, u, n: _Resp(u))
    findings = run_scanners("s-budget", TARGET, "safe-active", scanner_classes=[_prober("A", 20), _prober("B", 2)],
                            context=_ctx())
    assert len(fake.calls) == 4 + 2     # budget is per scanner
    assert [f.title for f in findings] == ["A done", "B done"]


# ---------------------------------------------------------------------------
# 4. No redundant probes
# ---------------------------------------------------------------------------

def _theme_scanner():
    s = ThemeScanner(TARGET)
    s.ENABLE_ACTIVE_PROBE = True
    return s


def test_theme_scanner_does_not_head_after_a_failed_get():
    s = _theme_scanner()

    def fake_get(url, **kw):
        return _Resp(url, text="<html></html>") if url == TARGET else None
    with patch.object(s, "_get", side_effect=fake_get) as get, patch.object(s, "_head") as head:
        s.scan()
    head.assert_not_called()
    assert get.call_count == 1 + len(DEFAULT_THEMES)


def test_theme_scanner_still_heads_after_a_non_theme_answer_and_does_not_refetch():
    s = _theme_scanner()

    def fake_get(url, **kw):
        if url == TARGET:
            return _Resp(url, text="<html></html>")
        return _Resp(url, status=403, text="")
    with patch.object(s, "_get", side_effect=fake_get) as get, \
         patch.object(s, "_head", return_value=_Resp("x", status=404)) as head:
        s.scan()
    assert head.call_count == len(DEFAULT_THEMES)
    assert get.call_count == 1 + len(DEFAULT_THEMES)   # no third request per theme


def test_theme_scanner_finding_unchanged_when_style_css_answers():
    s = _theme_scanner()
    css = "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.2\n*/"

    def fake_get(url, **kw):
        if url == TARGET:
            return _Resp(url, text="<html></html>")
        if "twentytwentyfour" in url:
            return _Resp(url, text=css, headers={"Content-Type": "text/css"})
        return None
    with patch.object(s, "_get", side_effect=fake_get), patch.object(s, "_head") as head:
        findings = s.scan()
    head.assert_not_called()
    assert [f.raw_data["version"] for f in findings] == ["1.2"]


# ---------------------------------------------------------------------------
# 5. TLS scanner and warnings
# ---------------------------------------------------------------------------

def test_tls_scanner_does_not_open_sockets_once_the_breaker_is_open():
    from scanners.tls_scanner import TLSScanner

    s = TLSScanner(TARGET)
    s.context = _ctx()
    s.context.breaker_reason = BREAKER_UNREACHABLE
    with patch("scanners.tls_scanner.guarded_create_connection") as conn:
        s.scan()
    conn.assert_not_called()


def test_tls_timeouts_feed_the_breaker_but_protocol_refusals_do_not():
    import ssl
    from scanners.tls_scanner import TLSScanner

    s = TLSScanner(TARGET)
    s.context = _ctx(max_consecutive_failures=2)
    with patch("scanners.tls_scanner.guarded_create_connection", side_effect=ssl.SSLError("no tls1.0")):
        s.scan()
    assert s.context.consecutive_failures == 0
    s2 = TLSScanner(TARGET)
    s2.context = _ctx(max_consecutive_failures=2)
    with patch("scanners.tls_scanner.guarded_create_connection", side_effect=TimeoutError("timed out")) as conn:
        s2.scan()
    assert s2.context.breaker_open
    assert conn.call_count == 2           # certificate + first protocol probe, then skipped


def test_unverified_scanner_sessions_do_not_emit_insecure_request_warnings():
    from urllib3.exceptions import InsecureRequestWarning
    from scanners import safe_http

    session = safe_http.create_scanner_session("ua", verify=False)
    adapter = session.get_adapter("https://example.org")
    assert isinstance(adapter, safe_http.GuardedHTTPAdapter)
    pool_cls = adapter.poolmanager.pool_classes_by_scheme["https"]
    pool = pool_cls("example.org", 443)

    class _Conn:
        is_closed = False
        is_verified = False
        proxy_is_verified = False
        host = "example.org"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        pool._validate_conn(_Conn())
    assert not [w for w in caught if issubclass(w.category, InsecureRequestWarning)]

    verified = safe_http.create_scanner_session("ua", verify=True)
    vpool = verified.get_adapter("https://example.org").poolmanager.pool_classes_by_scheme["https"]("example.org", 443)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        vpool._validate_conn(_Conn())
    assert [w for w in caught if issubclass(w.category, InsecureRequestWarning)]


def test_unverified_tls_notice_is_logged_once(caplog):
    from scanners import safe_http

    safe_http._unverified_tls_notice_logged = False
    with caplog.at_level("WARNING", logger="sentinelwp.scanners.safe_http"):
        for _ in range(5):
            safe_http.create_scanner_session("ua", verify=False)
    assert sum("verification is disabled" in r.getMessage() for r in caplog.records) == 1


# ---------------------------------------------------------------------------
# WAF answering 503 (e.g. Wordfence "access limited"): partial, not "complete"
# ---------------------------------------------------------------------------

def test_waf_503_answers_make_the_scan_partial_and_block_resolution(net):
    from core.scan_coverage import COVERAGE_PARTIAL, coverage_from_findings, resolution_scope
    net(lambda m, u, n: _Resp(u, status=503) if "probe-Blocked" in u else _Resp(u))
    ctx = _ctx(sleep=lambda s: None)
    findings = run_scanners("s-503", TARGET, "safe-active",
                            scanner_classes=[_prober("Clean", 3), _prober("Blocked", 4)], context=ctx)
    assert ctx.blocked_responses == 4 and ctx.blocked_scanners == ["Blocked"]
    assert not ctx.breaker_open  # the scan goes on: other checks still answer
    f = next(f for f in findings if f.title == PARTIAL_SCAN_TITLE_UNREACHABLE)
    assert f.raw_data["reason"] == "blocked" and "503" in f.description
    assert coverage_from_findings(findings)["state"] == COVERAGE_PARTIAL
    assert resolution_scope(findings) == {"Clean"}  # "Blocked" may not mark findings fixed


def test_a_couple_of_503_answers_do_not_make_the_scan_partial():
    ctx = _ctx(sleep=lambda s: None)
    ctx.record_response(503, {}, "X")
    ctx.record_response(503, {}, "X")
    ctx.record_response(200, {}, "Y")
    assert not ctx.blocked and ctx.coverage() == "complete"



def test_a_network_failure_in_one_check_makes_the_scan_partial(net):
    from core.scan_coverage import COVERAGE_PARTIAL, coverage_from_findings, resolution_scope
    net(lambda m, u, n: _timeout() if u.endswith("probe-Tls-0") else _Resp(u))
    ctx = _ctx(sleep=lambda s: None)
    findings = run_scanners("s-net", TARGET, "safe-active",
                            scanner_classes=[_prober("Clean", 3), _prober("Tls", 1)], context=ctx)
    assert not ctx.breaker_open and ctx.failed_scanners == ["Tls"]
    f = next(f for f in findings if f.title == PARTIAL_SCAN_TITLE_UNREACHABLE)
    assert f.raw_data["reason"] == "network_errors" and "Tls" in f.description
    assert coverage_from_findings(findings)["state"] == COVERAGE_PARTIAL
    assert resolution_scope(findings) == {"Clean"}


def test_port_80_probe_failure_is_an_observation_not_missing_coverage(net):
    from scanners.headers_scanner import HeadersScanner
    net(lambda m, u, n: _timeout() if u.startswith("http://") else _Resp(u))
    ctx = _ctx(sleep=lambda s: None)
    findings = run_scanners("s-80", TARGET, "safe-active", scanner_classes=[HeadersScanner], context=ctx)
    titles = [f.title for f in findings]
    assert "HTTP (Port 80) Not Answering" in titles
    assert PARTIAL_SCAN_TITLE_UNREACHABLE not in titles
    assert ctx.failed_scanners == [] and ctx.coverage() == "complete"
