"""Per-scan shared context.

One ScanContext is shared by every scanner of a single scan. It holds:

Homepage cache
    Most passive scanners start by fetching the target's homepage (headers,
    cookies, WAF fingerprint, theme, WordPress core). The first scanner fetches
    it and the others reuse it. Only plain GETs of the target root are shared
    (no custom headers, params or redirect options), so a scanner that needs a
    different request still makes it. Failed fetches (None) are not cached.
    Concurrent requests for the same URL wait for the first fetch.

Circuit breaker
    A target behind a WAF/firewall often accepts the first burst of probes and
    then silently drops every packet: each request then waits for a full
    timeout and a scan could hang for most of an hour. The context counts
    *consecutive* network failures (connect/read timeouts, refused or reset
    connections) to the target across all scanners; any HTTP response resets
    the count. At WSA_SCAN_MAX_CONSECUTIVE_TIMEOUTS failures (default 5) the
    breaker opens: further requests to the target are skipped at once and the
    engine skips the scanners that need the target. Consecutive HTTP 429
    answers open it too (rate limiting), after honouring a short Retry-After.

Pacing
    Active scans wait WSA_PROBE_DELAY_MS between requests to the target
    (shared across scanner threads), which keeps a scan under the thresholds
    of Imunify360 / ModSecurity / fail2ban.

Bot-protection challenge
    Some firewalls (BitNinja, Cloudflare, Sucuri, Imperva, DDoS-Guard) answer
    the homepage with a CAPTCHA or JavaScript challenge instead of the site.
    Such a page says nothing about the site, and may even carry decoy
    generator tags ("WordPress 2.5", "Joomla! 1.5") to mislead fingerprinting.
    The context notes it; the scan is then partial and not graded, and the
    detectors leave the page alone.

Deadline
    The engine gives the scanner phase a wall-clock budget; once it is spent
    every request to the target is skipped so running scanners return fast.

Only requests to the target's host (with or without "www.") go through the
breaker and pacing: third-party calls (DNS-over-HTTPS, vulnerability feeds)
are unaffected.
"""
from __future__ import annotations

import re
import threading
import time
from typing import Callable, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit

BREAKER_UNREACHABLE = "unreachable"
BREAKER_RATE_LIMITED = "rate_limited"
# HTTP 503 is what a WAF answers when it limits a visitor (e.g. Wordfence: "Your access
# to this site has been limited"). The scan goes on, but from this many 503 answers the
# results count as partial, and the scanners that got one may not mark findings as fixed.
BLOCKED_STATUS = 503
BLOCKED_PARTIAL_MIN = 3

# Challenge pages, by vendor: (where to look, lowercase marker). "server" is the
# Server header, "title" the <title>, "body" the first 20 kB of the page.
_CHALLENGE_SIGNATURES = (
    ("BitNinja", "server", "bitninja"),
    ("BitNinja", "body", "bitninja"),
    ("Cloudflare", "title", "just a moment"),
    ("Cloudflare", "title", "attention required! | cloudflare"),
    ("Cloudflare", "body", "challenge-platform"),
    ("Cloudflare", "body", "cf-chl"),
    ("Sucuri", "body", "sucuri website firewall"),
    ("Imperva", "body", "incapsula incident"),
    ("Imperva", "body", "_incapsula_resource"),
    ("DDoS-Guard", "server", "ddos-guard"),
    ("bot protection", "title", "captcha"),
    ("bot protection", "title", "anti-robot"),
    ("bot protection", "title", "verify you are human"),
    ("bot protection", "title", "are you a robot"),
)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def challenge_vendor(resp) -> Optional[str]:
    """The bot protection whose challenge page this is (an error status with a
    CAPTCHA or JavaScript challenge in place of the site), or None.

    A plain 403/503 is not enough: WordPress security plugins answer with
    pages of the site itself, which still identify the site."""
    status = getattr(resp, "status_code", None) if resp is not None else None
    if not isinstance(status, int) or status < 400:
        return None
    body = getattr(resp, "text", "")
    body = body[:20000] if isinstance(body, str) else ""
    title = _TITLE.search(body)
    where = {
        "server": str((getattr(resp, "headers", None) or {}).get("Server", "")).lower(),
        "title": title.group(1).strip().lower() if title else "",
        "body": body.lower(),
    }
    for vendor, part, marker in _CHALLENGE_SIGNATURES:
        if marker in where[part]:
            return vendor
    return None


def _normalize(url: str) -> str:
    parts = urlsplit((url or "").strip())
    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


def host_key(host: str) -> str:
    """Hostname without case and a leading "www." (same site)."""
    h = (host or "").lower().strip().strip("[]")
    return h[4:] if h.startswith("www.") else h


def _parse_retry_after(value) -> Optional[float]:
    """Seconds from a Retry-After header (delta-seconds or HTTP date)."""
    if value in (None, ""):
        return None
    try:
        return max(0.0, float(str(value).strip()))
    except ValueError:
        pass
    try:
        from datetime import datetime, timezone
        from email.utils import parsedate_to_datetime

        when = parsedate_to_datetime(str(value))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, IndexError):
        return None


class ScanContext:
    """State shared by the scanners of a single scan (thread-safe)."""

    def __init__(
        self,
        target_url: str,
        *,
        max_consecutive_failures: int = 0,
        max_consecutive_rate_limits: int = 0,
        probe_delay: float = 0.0,
        retry_after_cap: float = 3.0,
        max_duration: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.target_url = (target_url or "").rstrip("/")
        self._shareable = {_normalize(self.target_url)} if self.target_url else set()
        self._responses: Dict[str, object] = {}
        self._locks: Dict[str, threading.Lock] = {}
        self._guard = threading.Lock()
        self.hits = 0
        self.fetches = 0

        self._target_hosts: set = set()
        self.add_target_host(urlsplit(self.target_url).hostname or "")

        self._clock = clock
        self._sleep = sleep
        self.max_consecutive_failures = max(0, int(max_consecutive_failures or 0))
        self.max_consecutive_rate_limits = max(0, int(max_consecutive_rate_limits or 0))
        self.probe_delay = max(0.0, float(probe_delay or 0.0))
        self.retry_after_cap = max(0.0, float(retry_after_cap or 0.0))
        self.max_duration = max(0.0, float(max_duration or 0.0))
        self.started_at = clock()
        self.deadline = self.started_at + self.max_duration if self.max_duration else None

        self.consecutive_failures = 0
        self.consecutive_rate_limits = 0
        self.total_failures = 0
        self.total_responses = 0
        # Real HTTP answers (any status but 429): a TLS handshake or a wall of
        # 429s does not prove the scanners could look at the site.
        self.http_responses_received = 0
        self.skipped_requests = 0
        self.blocked_responses = 0
        self.blocked_scanners: List[str] = []
        # Scanners that hit a network failure (timeout, refused, reset) on a request
        # their results depend on: the scan is partial and they may not mark findings fixed.
        self.failed_scanners: List[str] = []
        # Scanner bookkeeping (filled by core.scan_engine.run_scanners).
        self.completed_scanners: List[str] = []
        self.skipped_scanners: List[tuple] = []
        self.interrupted_scanners: List[str] = []
        self.breaker_reason: Optional[str] = None
        self.breaker_detail: dict = {}
        self.deadline_hit = False
        # Bot protection that answered the homepage with a challenge page:
        # {"vendor", "status", "url"} or None.
        self.challenge: Optional[dict] = None
        self._last_failures: List[dict] = []
        self._next_slot = 0.0

    # ------------------------------------------------------------- homepage
    def add_shareable(self, url: str) -> None:
        """Allow another root URL to be shared (e.g. the detected WordPress root)."""
        if url:
            with self._guard:
                self._shareable.add(_normalize(url))
            self.add_target_host(urlsplit(url).hostname or "")

    def is_shareable(self, url: str, kwargs: dict) -> bool:
        # Only the default request shape is shared: any extra option (headers,
        # params, allow_redirects=False, timeout, ...) means a different request.
        return not kwargs and _normalize(url) in self._shareable

    def get(self, url: str, fetch: Callable[[], Optional[object]]) -> Optional[object]:
        key = _normalize(url)
        with self._guard:
            if key in self._responses:
                self.hits += 1
                return self._responses[key]
            lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            with self._guard:
                if key in self._responses:
                    self.hits += 1
                    return self._responses[key]
            resp = fetch()
            vendor = challenge_vendor(resp)
            with self._guard:
                self.fetches += 1
                if resp is not None:
                    self._responses[key] = resp
                if vendor and self.challenge is None:
                    self.challenge = {"vendor": vendor, "status": resp.status_code, "url": url}
            return resp

    # --------------------------------------------------------------- target
    def add_target_host(self, host: str) -> None:
        key = host_key(host)
        if key:
            with self._guard:
                self._target_hosts.add(key)

    def is_target_url(self, url: str) -> bool:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            return False
        return host_key(host) in self._target_hosts

    # ------------------------------------------------------ breaker/deadline
    @property
    def breaker_open(self) -> bool:
        return self.breaker_reason is not None

    def deadline_expired(self) -> bool:
        if self.deadline is None:
            return False
        if self._clock() >= self.deadline:
            self.deadline_hit = True
            return True
        return False

    def elapsed(self) -> float:
        return self._clock() - self.started_at

    def target_blocked(self) -> Optional[str]:
        """Why requests to the target must be skipped now, or None."""
        if self.breaker_reason is not None:
            return self.breaker_reason
        if self.deadline_expired():
            return "deadline"
        return None

    def note_skipped(self) -> None:
        with self._guard:
            self.skipped_requests += 1

    def record_response(self, status_code: int, headers=None, scanner: str = "") -> None:
        """Any HTTP answer proves the target is reachable: reset the failure
        count. 429 is counted separately and honours a capped Retry-After;
        503 (a WAF limiting the scanner) is counted per scanner."""
        with self._guard:
            self.total_responses += 1
            self.consecutive_failures = 0
            if status_code == BLOCKED_STATUS:
                self.blocked_responses += 1
                if scanner and scanner not in self.blocked_scanners:
                    self.blocked_scanners.append(scanner)
            if status_code and status_code != 429:
                self.http_responses_received += 1
            if status_code != 429:
                self.consecutive_rate_limits = 0
                return
            self.consecutive_rate_limits += 1
            if (self.max_consecutive_rate_limits
                    and self.consecutive_rate_limits >= self.max_consecutive_rate_limits):
                if self.breaker_reason is None:
                    self.breaker_reason = BREAKER_RATE_LIMITED
                    self.breaker_detail = {
                        "consecutive_rate_limits": self.consecutive_rate_limits,
                        "elapsed_seconds": round(self.elapsed(), 1),
                    }
                return
            retry = _parse_retry_after((headers or {}).get("Retry-After"))
            wait = min(self.retry_after_cap, 1.0 if retry is None else retry)
            if wait > 0:
                # Push back the next request to the target (pace() waits).
                self._next_slot = max(self._next_slot, self._clock() + wait)

    def record_failure(self, url: str, error: str, scanner: str = "", optional: bool = False) -> None:
        """A network failure talking to the target (timeout, refused, reset).

        optional: a probe whose failure is itself an observation (e.g. plain HTTP on
        port 80 for an HTTPS site); it counts toward the breaker but not toward coverage.
        """
        with self._guard:
            if scanner and not optional and scanner not in self.failed_scanners:
                self.failed_scanners.append(scanner)
            self.total_failures += 1
            self.consecutive_failures += 1
            self._last_failures.append({"url": url, "error": error[:200], "scanner": scanner})
            self._last_failures = self._last_failures[-5:]
            if (self.max_consecutive_failures
                    and self.consecutive_failures >= self.max_consecutive_failures
                    and self.breaker_reason is None):
                self.breaker_reason = BREAKER_UNREACHABLE
                self.breaker_detail = {
                    "scanner": scanner,
                    "url": url,
                    "error": error[:200],
                    "consecutive_failures": self.consecutive_failures,
                    "elapsed_seconds": round(self.elapsed(), 1),
                    "last_failures": list(self._last_failures),
                }

    def pace(self) -> None:
        """Wait for this request's slot: requests to the target are spaced by
        probe_delay (and pushed back by a 429 Retry-After), across threads."""
        with self._guard:
            now = self._clock()
            slot = max(now, self._next_slot)
            self._next_slot = slot + self.probe_delay
        wait = slot - now
        if wait > 0:
            self._sleep(wait)

    # ------------------------------------------------------------- coverage
    def mark_scanner(self, name: str, outcome: str, reason: str = "") -> None:
        """Record how a scanner ended: completed, interrupted (cut short by
        the breaker or the deadline) or skipped (never started)."""
        with self._guard:
            if outcome == "completed":
                self.completed_scanners.append(name)
            elif outcome == "interrupted":
                self.interrupted_scanners.append(name)
            else:
                self.skipped_scanners.append((name, reason))

    @property
    def cut_short(self) -> bool:
        return self.breaker_reason is not None or self.deadline_hit

    @property
    def blocked(self) -> bool:
        """The target's firewall refused enough requests (HTTP 503) to make the results partial."""
        return self.blocked_responses >= BLOCKED_PARTIAL_MIN

    def coverage(self) -> str:
        """complete / partial / unreachable (see core/scan_coverage.py).

        Unreachable: not one HTTP answer came back while requests to the
        target failed (timeouts, refused connections) or only got 429. A scan
        that never contacted the target, or only ran out of time, is not
        unreachable.
        """
        from core.scan_coverage import COVERAGE_COMPLETE, COVERAGE_PARTIAL, COVERAGE_UNREACHABLE

        if self.http_responses_received == 0 and (self.total_failures > 0 or self.breaker_reason is not None):
            return COVERAGE_UNREACHABLE
        if self.cut_short or self.skipped_scanners or self.blocked or self.failed_scanners or self.challenge:
            return COVERAGE_PARTIAL
        return COVERAGE_COMPLETE

    def summary(self) -> dict:
        return {
            "breaker": self.breaker_reason,
            "breaker_detail": dict(self.breaker_detail),
            "deadline_hit": self.deadline_hit,
            "max_duration_seconds": self.max_duration,
            "elapsed_seconds": round(self.elapsed(), 1),
            "responses": self.total_responses,
            "http_responses_received": self.http_responses_received,
            "network_failures": self.total_failures,
            "skipped_requests": self.skipped_requests,
            "blocked_responses": self.blocked_responses,
            "blocked_scanners": list(self.blocked_scanners),
            "failed_scanners": list(self.failed_scanners),
            "challenge": dict(self.challenge) if self.challenge else None,
            "homepage_fetches": self.fetches,
            "homepage_reuses": self.hits,
        }
