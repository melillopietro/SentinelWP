"""How much of the target a completed scan actually covered.

A scan always ends COMPLETED when its scanners ran, but that does not mean
it looked at the target:

complete
    every scanner of the profile ran to the end.
partial
    the target answered at least one HTTP request, then the circuit breaker
    opened (target stopped answering / rate limiting) or the scan deadline
    passed, so some scanners were skipped or cut short; or the target's WAF
    refused several requests with HTTP 503, so some checks saw an error page. Score and grade are
    computed on the findings collected; findings that only the skipped
    scanners could confirm are not treated as fixed.
    When a scanner the grade depends on (SCANNERS_REQUIRED_FOR_GRADE: headers,
    TLS, plugins) never ran, the scan is "partial, not graded": score None,
    grade "N/A" and a note saying so. Fewer checks mean fewer findings, so the
    grade such a scan would get is better than the site deserves (a full scan
    cut short after a minute once scored B+ with headers, TLS and plugins never
    checked). Its findings are still recorded; the asset's risk score is kept.
partial, challenge
    the homepage was a bot-protection challenge page (BitNinja, Cloudflare,
    Sucuri, Imperva CAPTCHA or JavaScript check) instead of the site. The
    scanners saw that page, not the site, so the scan is not graded, WordPress
    is "Unknown", nothing is marked fixed and the asset is left as it was.
unreachable
    no HTTP response came back from the target at all (only WHOIS / DNS
    ran). Such a scan proves nothing about the site: score is None, grade
    "N/A", WordPress status "Unknown", and the asset's posture, technology
    inventory and open findings are left as they were.

The engine (core/scan_engine.run_scanners) records the coverage in the
raw_data of the INFO resilience finding it adds to a cut-short scan, so the
information travels with the findings through every runner (sync, async,
Celery) and is still available when the scan is read back from the database.
"""
from __future__ import annotations

from typing import Iterable, Optional

COVERAGE_COMPLETE = "complete"
COVERAGE_PARTIAL = "partial"
COVERAGE_UNREACHABLE = "unreachable"

GRADE_NOT_AVAILABLE = "N/A"
# The homepage was a bot-protection challenge page (scanners/scan_context.py):
# partial, not graded, and the asset is left as it was, like an unreachable scan.
REASON_CHALLENGE = "challenge"
PARTIAL_NOTE_PREFIX = "Partial scan"
NOT_GRADED_NOTE = "not graded"

# The checks behind most of the score: a scan that never ran one of them cannot
# be graded (see the module docstring). Every scan profile includes all three.
SCANNERS_REQUIRED_FOR_GRADE = ("HeadersScanner", "TLSScanner", "PluginScanner")

_REASON_LABELS = {
    "unreachable": "the target stopped answering (network timeouts or refused connections)",
    "rate_limited": "the target rate-limited the scanner (HTTP 429)",
    "deadline": "the scan reached its time limit",
    "blocked": "the target's firewall refused some requests (HTTP 503)",
    "network_errors": "some requests to the target failed with network errors",
    REASON_CHALLENGE: "the site's bot protection answered with a challenge page (CAPTCHA) instead of the site",
}


def _raw(finding) -> dict:
    raw = getattr(finding, "raw_data", None)
    return raw if isinstance(raw, dict) else {}


def coverage_from_findings(findings: Optional[Iterable]) -> dict:
    """Coverage of a scan, read from its resilience findings.

    Returns {"state", "reasons", "skipped_scanners", "completed_scanners",
    "http_responses"}; completed_scanners is None when unknown (a complete
    scan, or one recorded before coverage tracking existed).
    """
    state = COVERAGE_COMPLETE
    reasons: list = []
    skipped: list = []
    completed = None
    http_responses = None
    for f in findings or []:
        raw = _raw(f)
        if not raw.get("scan_partial"):
            continue
        if raw.get("coverage") == COVERAGE_UNREACHABLE:
            state = COVERAGE_UNREACHABLE
        elif state == COVERAGE_COMPLETE:
            state = COVERAGE_PARTIAL
        reason = raw.get("reason")
        if reason and reason not in reasons:
            reasons.append(reason)
        for name in raw.get("skipped_scanners") or []:
            if name not in skipped:
                skipped.append(name)
        if raw.get("completed_scanners") is not None:
            completed = list(raw.get("completed_scanners") or [])
        if raw.get("http_responses_received") is not None:
            http_responses = raw.get("http_responses_received")
    return {
        "state": state,
        "reasons": reasons,
        "skipped_scanners": skipped,
        "completed_scanners": completed,
        "http_responses": http_responses,
    }


def missing_grade_scanners(coverage: dict) -> list:
    """Scanners the grade depends on that this scan skipped (empty: gradeable)."""
    skipped = set(coverage.get("skipped_scanners") or [])
    return [name for name in SCANNERS_REQUIRED_FOR_GRADE if name in skipped]


def scan_coverage(scan, findings: Optional[Iterable] = None) -> dict:
    """Coverage of a scan object (findings default to scan.findings), with a
    fallback on grade/notes for scans whose findings were not loaded."""
    info = coverage_from_findings(findings if findings is not None else getattr(scan, "findings", None))
    grade = getattr(scan, "grade", None) or ""
    if _is_completed(scan) and grade:
        # The stored grade is the per-scan truth: the coverage finding is one
        # record shared by every scan that reported it (deduplicated by
        # fingerprint) and describes the latest of them, not necessarily this
        # one. An unreachable scan is stored without a grade, and so is a
        # partial one whose note says it was not graded.
        notes_text = getattr(scan, "notes", None) or ""
        if grade == GRADE_NOT_AVAILABLE and NOT_GRADED_NOTE in notes_text:
            info["state"] = COVERAGE_PARTIAL
        elif grade == GRADE_NOT_AVAILABLE:
            info["state"] = COVERAGE_UNREACHABLE
        elif info["state"] == COVERAGE_UNREACHABLE:
            info["state"] = COVERAGE_PARTIAL
    notes = getattr(scan, "notes", None) or ""
    if PARTIAL_NOTE_PREFIX in notes:
        if info["state"] == COVERAGE_COMPLETE:
            info["state"] = COVERAGE_PARTIAL
        # The note was written by this scan; the shared coverage finding may
        # list the skipped scanners of a later scan of the same target.
        info["skipped_scanners"] = _skipped_from_note(notes)
    info["graded"] = (getattr(scan, "grade", None) or "") != GRADE_NOT_AVAILABLE
    # What can be said about the site itself: "challenge" when only a
    # bot-protection challenge page was seen (the WordPress tile and the
    # technology stack then say "Unknown", not "Not WordPress").
    info["site_state"] = (REASON_CHALLENGE if info["state"] == COVERAGE_PARTIAL and REASON_CHALLENGE in info["reasons"]
                          else info["state"])
    info["reason_labels"] = [_REASON_LABELS.get(r, r) for r in info["reasons"]]
    return info


def _skipped_from_note(notes: str) -> list:
    marker = "(skipped: "
    start = notes.find(marker)
    if start < 0:
        return []
    end = notes.find(")", start)
    body = notes[start + len(marker):end if end >= 0 else None]
    return [name.strip() for name in body.split(",") if name.strip()]


def _is_completed(scan) -> bool:
    status = getattr(scan, "status", None)
    value = getattr(status, "value", status)
    return str(value or "").lower() == "completed"


def resolution_scope(findings: Optional[Iterable]) -> Optional[set]:
    """Scanners whose previously reported findings this scan may mark as
    fixed when they are not seen again.

    None means "all of them" (a complete scan). An unreachable scan may
    resolve nothing (empty set); a partial scan only the scanners that ran
    to the end.
    """
    info = coverage_from_findings(findings)
    if info["state"] == COVERAGE_COMPLETE:
        return None
    if info["state"] == COVERAGE_UNREACHABLE or REASON_CHALLENGE in info["reasons"]:
        return set()
    return set(info["completed_scanners"] or [])


def may_resolve(finding, scope: Optional[set]) -> bool:
    """Whether a finding not seen again may be marked fixed by this scan."""
    if scope is None:
        return True
    return _raw(finding).get("source_scanner") in scope
