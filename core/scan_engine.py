"""
Scan execution engine shared by every scan runner.

The synchronous orchestrator (run_scan), the in-process async runner and the
Celery worker all go through the same steps:

1. run_scanners       - run the profile's scanners (one step per scanner);
2. complete_scan      - WordPress metadata, vulnerability intelligence,
                        score and grade, status COMPLETED;
3. persist_completed_scan - save the scan, run finding lifecycle processing
                        (fingerprints, dedup, SLA, reopen), update the asset
                        posture and technology inventory, compute the
                        differential and send notifications;
4. record_scan_failure - the single way a scan ends up FAILED.

Runners only differ in how they report progress and handle job claims.
"""
from __future__ import annotations

import logging
import os
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Callable, List, Optional

from core import repository
from core.models import Finding, ScanResult, ScanStatus, Severity
from core.scan_coverage import (
    COVERAGE_COMPLETE, COVERAGE_UNREACHABLE, GRADE_NOT_AVAILABLE, NOT_GRADED_NOTE, REASON_CHALLENGE,
    coverage_from_findings,
    missing_grade_scanners, resolution_scope,
)

logger = logging.getLogger("sentinelwp.scan_engine")

try:  # Celery is optional for the local backend.
    from celery.exceptions import SoftTimeLimitExceeded as _SoftTimeLimitExceeded
except Exception:  # pragma: no cover - celery always installed in the image
    class _SoftTimeLimitExceeded(Exception):
        pass


class ScanCancelled(InterruptedError):
    """Raised between scanner steps when the scan job was cancelled.

    Subclasses InterruptedError so the Celery task's existing cancellation
    handler catches it.
    """


# Exceptions that must stop the scan instead of becoming a per-scanner
# "Scanner Error" finding.
_ABORTING_EXCEPTIONS = (ScanCancelled, _SoftTimeLimitExceeded, KeyboardInterrupt)

# Severities that trigger a "finding.created" notification.
NOTIFY_SEVERITIES = (Severity.CRITICAL, Severity.HIGH)
_NOTIFYING_INTEGRATION_TYPES = ("webhook", "slack", "teams")

StepCallback = Callable[[int, int, str], None]

# Upper bound for WSA_SCANNER_CONCURRENCY: polite to the target, and the
# per-scan request budget / rate limiting stay meaningful.
MAX_SCANNER_CONCURRENCY = 4


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# 1. Scanners
# ---------------------------------------------------------------------------

def scanner_concurrency() -> int:
    """Scanners run in parallel after WordPress detection (1 = sequential).

    WSA_SCANNER_CONCURRENCY, default 1, capped at MAX_SCANNER_CONCURRENCY so a
    scan never opens more than a handful of simultaneous connections to the
    target.
    """
    try:
        value = int(os.getenv("WSA_SCANNER_CONCURRENCY", "1"))
    except (TypeError, ValueError):
        value = 1
    return max(1, min(MAX_SCANNER_CONCURRENCY, value))


def _run_one(scan_id: str, scanner_cls, target_url: str, scan_mode: str,
             prior: List[Finding], context) -> List[Finding]:
    """Run one scanner; a failure becomes an INFO "Scanner Error" finding."""
    from scanners.orchestrator import prepare_scanner

    name = getattr(scanner_cls, "__name__", str(scanner_cls))
    scanner = None
    try:
        scanner = prepare_scanner(scanner_cls, target_url, scan_mode, prior, context=context)
        produced = list(scanner.scan() or [])
        for f in produced:
            f.scan_id = scan_id
            # Which scanner reported it: a later partial scan only treats a
            # finding as fixed when this scanner ran to the end. Not part of
            # the fingerprint (that uses raw_data["scanner"]).
            if isinstance(f.raw_data, dict):
                f.raw_data.setdefault("source_scanner", name)
        if context is not None:
            cut_short = bool(getattr(scanner, "target_cut_short", False))
            context.mark_scanner(name, "interrupted" if cut_short else "completed")
        return produced
    except _ABORTING_EXCEPTIONS:
        raise
    except Exception as exc:
        logger.warning("[%s] Scanner %s failed: %s", scan_id, name, exc)
        if context is not None:
            context.mark_scanner(name, "interrupted")
        return [
            Finding(
                scan_id=scan_id,
                category="error",
                title=f"Scanner Error: {name}",
                description=str(exc)[:500],
                severity=Severity.INFO,
                confidence=0.5,
            )
        ]
    finally:
        if scanner is not None:
            try:
                scanner.close()
            except Exception:
                logger.debug("[%s] Closing scanner %s failed", scan_id, name, exc_info=True)


ACTIVE_MODES = ("safe-active", "full")

PARTIAL_SCAN_TITLE_UNREACHABLE = "Target Unreachable or Rate-Limited During Scan"
PARTIAL_SCAN_TITLE_DEADLINE = "Scan Partially Completed: Time Limit Reached"
PARTIAL_SCAN_TITLE_CHALLENGE = "Scan Partially Completed: Bot-Protection Challenge Instead of the Site"


def build_scan_context(target_url: str, scan_mode: str):
    """The per-scan ScanContext with the resilience settings of this mode."""
    from config import (
        probe_delay_seconds, retry_after_cap_seconds, scan_max_consecutive_rate_limits,
        scan_max_consecutive_timeouts, scan_max_duration_seconds,
    )
    from scanners.scan_context import ScanContext

    return ScanContext(
        target_url,
        max_consecutive_failures=scan_max_consecutive_timeouts(),
        max_consecutive_rate_limits=scan_max_consecutive_rate_limits(),
        probe_delay=probe_delay_seconds() if scan_mode in ACTIVE_MODES else 0.0,
        retry_after_cap=retry_after_cap_seconds(),
        max_duration=scan_max_duration_seconds(scan_mode),
    )


def _skip_reason(context, scanner_cls) -> Optional[str]:
    """Why a scanner must not start: scan deadline passed (every scanner) or
    circuit breaker open (scanners that need the target)."""
    if context.deadline_expired():
        return "deadline"
    if context.breaker_open and getattr(scanner_cls, "REQUIRES_TARGET", True):
        return context.breaker_reason
    return None


def resilience_findings(scan_id: str, context, skipped: List[tuple]) -> List[Finding]:
    """INFO findings that explain a partial scan (target stopped answering,
    rate limiting, time limit). Empty when the scan ran in full."""
    from scanners.scan_context import BREAKER_RATE_LIMITED

    out: List[Finding] = []
    coverage = context.coverage()
    skipped_names = [name for name, _reason in skipped]
    summary = {
        **context.summary(),
        "coverage": coverage,
        # A scanner that got 503 answers did not see everything: it may not mark findings fixed.
        "completed_scanners": [n for n in context.completed_scanners
                               if n not in context.blocked_scanners and n not in context.failed_scanners],
        "interrupted_scanners": list(context.interrupted_scanners),
    }
    detail = context.breaker_detail
    unreachable = coverage == COVERAGE_UNREACHABLE
    if unreachable and not context.breaker_open:
        # No HTTP answer at all, but too few failures to open the breaker
        # (or the deadline came first): still say so plainly.
        reason = "deadline" if context.deadline_hit else "unreachable"
        out.append(Finding(
            scan_id=scan_id,
            category="configuration",
            title=PARTIAL_SCAN_TITLE_UNREACHABLE,
            description=(
                f"No HTTP response was received from the target "
                f"({context.total_failures} network failures"
                + (", then the scan time limit was reached" if context.deadline_hit else "")
                + "). The scan cannot assess the site: no score or grade is given and the "
                "asset's previous posture and open findings are kept unchanged."
                + (f" Scanners not run: {', '.join(skipped_names)}." if skipped_names else "")
            ),
            severity=Severity.INFO,
            confidence=0.9,
            remediation=(
                "Check that the site is online and reachable from the scanner (DNS, firewall, WAF "
                "allow-list), then run the scan again."
            ),
            raw_data={"scan_partial": True, "reason": reason,
                      "skipped_scanners": skipped_names, **summary},
        ))
        return out
    if context.breaker_open:
        if context.breaker_reason == BREAKER_RATE_LIMITED:
            cause = (
                f"the target answered HTTP 429 Too Many Requests "
                f"{detail.get('consecutive_rate_limits', '?')} times in a row "
                f"after {detail.get('elapsed_seconds', '?')} s"
            )
        else:
            cause = (
                f"the target stopped answering after {detail.get('elapsed_seconds', '?')} s: "
                f"{detail.get('consecutive_failures', '?')} consecutive network failures, the last one "
                f"while {detail.get('scanner') or 'a scanner'} requested {detail.get('url', '?')} "
                f"({detail.get('error', 'timeout')})"
            )
        out.append(Finding(
            scan_id=scan_id,
            category="configuration",
            title=PARTIAL_SCAN_TITLE_UNREACHABLE,
            description=(
                f"The scan was cut short because {cause}. Further requests to the target were "
                f"skipped instead of waiting for more timeouts"
                + (f"; scanners not run: {', '.join(skipped_names)}" if skipped_names else "")
                + (". No HTTP response was received at all, so the scan cannot assess the site: "
                   "no score or grade is given and the asset's previous posture is kept. "
                   if unreachable else
                   ". Results are partial: issues those checks would have found may be missing. ")
                + 
                "A web application firewall or host firewall (Imunify360, ModSecurity, fail2ban, a CDN) "
                "blocking the scanner after its first probes is the usual cause."
            ),
            severity=Severity.INFO,
            confidence=0.9,
            remediation=(
                "For an authorized assessment, allow-list the scanner's IP address in the WAF/firewall "
                "(or raise WSA_PROBE_DELAY_MS so probes are sent more slowly), then run the scan again; "
                "a passive scan sends far fewer requests."
            ),
            raw_data={"scan_partial": True, "reason": context.breaker_reason,
                      "skipped_scanners": skipped_names, **summary},
        ))
    if context.blocked and not context.breaker_open and not unreachable:
        blocked_names = list(context.blocked_scanners)
        out.append(Finding(
            scan_id=scan_id,
            category="configuration",
            title=PARTIAL_SCAN_TITLE_UNREACHABLE,
            description=(
                f"The target's firewall refused {context.blocked_responses} of the scanner's requests "
                f"with HTTP 503 (a WAF such as Wordfence answers this way when it limits a visitor)"
                + (f"; affected checks: {', '.join(blocked_names)}" if blocked_names else "")
                + ". Results are partial: issues behind the refused requests may be missing, and "
                "findings those checks reported before are not marked as fixed."
            ),
            severity=Severity.INFO,
            confidence=0.9,
            remediation=(
                "For an authorized assessment, allow-list the scanner's IP address in the WAF "
                "(Wordfence: Firewall > Allowlisted IP addresses) or wait for the block to expire, "
                "then run the scan again."
            ),
            raw_data={"scan_partial": True, "reason": "blocked",
                      "skipped_scanners": skipped_names, **summary},
        ))
    challenge = getattr(context, "challenge", None)
    if challenge and not unreachable:
        vendor = challenge["vendor"]
        who = "bot protection" if vendor == "bot protection" else f"{vendor} bot protection"
        out.append(Finding(
            scan_id=scan_id,
            category="configuration",
            title=PARTIAL_SCAN_TITLE_CHALLENGE,
            description=(
                f"The site's {who} answered the homepage with a challenge page (CAPTCHA or JavaScript "
                f"check, HTTP {challenge['status']}) instead of the site. The scanner saw that page, not "
                "the site: its software, plugins and versions could not be identified, and the page may "
                "carry decoy fingerprints. The scan is partial and not graded; the asset's previous "
                "posture, inventory and open findings are kept unchanged."
            ),
            severity=Severity.INFO,
            confidence=0.9,
            remediation=(
                f"For an authorized assessment, allow-list the scanner's IP address in the {who} "
                "(or turn the challenge off for it), then run the scan again."
            ),
            raw_data={"scan_partial": True, "reason": "challenge", "challenge": dict(challenge),
                      "skipped_scanners": skipped_names, **summary, "completed_scanners": []},
        ))
    failed_only = [n for n in context.failed_scanners if n not in context.blocked_scanners]
    if failed_only and not context.breaker_open and not unreachable:
        last = [f for f in getattr(context, "_last_failures", []) if f.get("scanner") in failed_only]
        examples = "; ".join(f"{f.get('scanner')}: {f.get('url')} ({f.get('error', '')[:80]})" for f in last[-3:])
        out.append(Finding(
            scan_id=scan_id,
            category="configuration",
            title=PARTIAL_SCAN_TITLE_UNREACHABLE,
            description=(
                f"Some requests to the target failed with network errors (timeouts or refused or reset "
                f"connections), so these checks could not finish: {', '.join(failed_only)}."
                + (f" Last failures: {examples}." if examples else "")
                + " Results are partial: findings those checks reported before are not marked as fixed."
            ),
            severity=Severity.INFO,
            confidence=0.9,
            remediation=(
                "Run the scan again; if the failures persist, check the network path to the site "
                "(VPN, proxy, firewall) and the site's availability."
            ),
            raw_data={"scan_partial": True, "reason": "network_errors",
                      "skipped_scanners": skipped_names, **summary},
        ))
    if context.deadline_hit and not (unreachable and out):
        out.append(Finding(
            scan_id=scan_id,
            category="configuration",
            title=PARTIAL_SCAN_TITLE_DEADLINE,
            description=(
                f"The scanner phase reached its time limit of {int(context.max_duration)} s "
                f"(WSA_SCAN_MAX_DURATION_SECONDS) and was stopped; the findings collected so far "
                f"were kept"
                + (f". Scanners not run: {', '.join(skipped_names)}" if skipped_names else "")
                + ". Results are partial."
            ),
            severity=Severity.INFO,
            confidence=0.9,
            remediation="Run the scan again; if the target is slow, raise WSA_SCAN_MAX_DURATION_SECONDS.",
            raw_data={"scan_partial": True, "reason": "deadline",
                      "skipped_scanners": skipped_names, **summary},
        ))
    return out


def run_scanners(
    scan_id: str,
    target_url: str,
    scan_mode: str,
    *,
    scanner_classes: Optional[list] = None,
    on_step: Optional[StepCallback] = None,
    concurrency: Optional[int] = None,
    context=None,
) -> List[Finding]:
    """Run the scanners of a profile and return their findings.

    on_step(step_number, total_steps, scanner_name) is called before each
    scanner starts, always from the calling thread and in profile order; it
    may raise ScanCancelled to stop the scan. A scanner that fails yields an
    INFO "Scanner Error" finding and the scan goes on.

    All scanners share one ScanContext, so the homepage is downloaded once.
    The first scanner (WordPress detection) always runs alone; the scanners
    after it only depend on its findings, so with concurrency > 1 they run on
    a small thread pool. Findings are returned in profile order whatever the
    completion order, so results are deterministic.

    Resilience (see scanners/scan_context.py): when the target stops
    answering (circuit breaker) the scanners that need it are skipped, and
    when the scan's time limit passes every remaining scanner is skipped;
    either way the findings collected so far are returned with an INFO
    finding explaining the partial result, so the scan still completes.
    """
    from scanners.orchestrator import SCAN_PROFILES

    if scanner_classes is None:
        scanner_classes = SCAN_PROFILES.get(scan_mode, SCAN_PROFILES["passive"])
    classes = list(scanner_classes)
    total = len(classes)
    workers = scanner_concurrency() if concurrency is None else max(1, min(MAX_SCANNER_CONCURRENCY, concurrency))
    if context is None:
        context = build_scan_context(target_url, scan_mode)
    findings: List[Finding] = []
    skipped: List[tuple] = []

    def _name(cls) -> str:
        return getattr(cls, "__name__", str(cls))

    def _should_skip(cls) -> bool:
        reason = _skip_reason(context, cls)
        if reason is not None:
            skipped.append((_name(cls), reason))
            context.mark_scanner(_name(cls), "skipped", reason)
            logger.info("[%s] Skipping %s: %s", scan_id, _name(cls), reason)
            return True
        return False

    def _finish(result: List[Finding]) -> List[Finding]:
        result.extend(resilience_findings(scan_id, context, skipped))
        summary = context.summary()
        if summary["breaker"] or summary["deadline_hit"]:
            detail = summary["breaker_detail"]
            logger.warning(
                "[%s] Partial scan of %s: breaker=%s deadline_hit=%s after %ss "
                "(last failure: %s %s); skipped scanners: %s",
                scan_id, target_url, summary["breaker"], summary["deadline_hit"], summary["elapsed_seconds"],
                detail.get("scanner", "-"), detail.get("url", "-"), ", ".join(n for n, _ in skipped) or "-",
            )
        else:
            logger.debug("[%s] Scan context: %s", scan_id, summary)
        return result

    if workers == 1 or total <= 2:
        for idx, scanner_cls in enumerate(classes, 1):
            if on_step is not None:
                on_step(idx, total, _name(scanner_cls))
            if _should_skip(scanner_cls):
                continue
            findings.extend(_run_one(scan_id, scanner_cls, target_url, scan_mode, findings, context))
        return _finish(findings)

    # Step 1 alone: later scanners are prepared from its findings.
    if on_step is not None:
        on_step(1, total, _name(classes[0]))
    if not _should_skip(classes[0]):
        findings.extend(_run_one(scan_id, classes[0], target_url, scan_mode, findings, context))
    prior = list(findings)

    results: dict = {}
    pending = {}
    next_idx = 1
    aborted: Optional[BaseException] = None
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"scan-{scan_id[:8]}") as pool:
        try:
            while next_idx < total or pending:
                while next_idx < total and len(pending) < workers and aborted is None:
                    scanner_cls = classes[next_idx]
                    if on_step is not None:
                        on_step(next_idx + 1, total, _name(scanner_cls))
                    if _should_skip(scanner_cls):
                        next_idx += 1
                        continue
                    fut = pool.submit(_run_one, scan_id, scanner_cls, target_url, scan_mode, prior, context)
                    pending[fut] = next_idx
                    next_idx += 1
                if not pending:
                    break
                done, _ = wait(list(pending), return_when=FIRST_COMPLETED)
                for fut in done:
                    idx = pending.pop(fut)
                    try:
                        results[idx] = fut.result()
                    except _ABORTING_EXCEPTIONS as exc:
                        aborted = aborted or exc
                if aborted is not None:
                    next_idx = total  # submit nothing more; let running scanners finish
        except _ABORTING_EXCEPTIONS as exc:
            aborted = exc
            for fut in pending:
                fut.cancel()
    if aborted is not None:
        raise aborted

    for idx in range(1, total):
        findings.extend(results.get(idx, []))
    return _finish(findings)


# ---------------------------------------------------------------------------
# 2. Completion
# ---------------------------------------------------------------------------

def complete_scan(scan: ScanResult, findings: List[Finding]) -> ScanResult:
    """Metadata, vulnerability intelligence, score; marks the scan COMPLETED."""
    from core.scan_pipeline import finalize_and_score_scan, mark_scan_completed

    finalize_and_score_scan(findings, scan)
    for f in scan.findings:
        f.scan_id = scan.id
        f.tenant_id = scan.tenant_id
        f.asset_id = scan.asset_id
    partial = [f for f in scan.findings if (getattr(f, "raw_data", None) or {}).get("scan_partial")]
    if partial:
        coverage = coverage_from_findings(scan.findings)
        if coverage["state"] == COVERAGE_UNREACHABLE:
            # Nothing was learned about the site: no grade (an empty finding
            # list would otherwise score A+) and WordPress status unknown,
            # not "Not WordPress".
            scan.score = None
            scan.grade = GRADE_NOT_AVAILABLE
            scan.is_wordpress = scan.wordpress_detected = False
            scan.wp_version = scan.wordpress_version = "Unknown"
            scan.wp_version_source = scan.wordpress_version_source = None
            scan.wp_version_confidence = scan.wordpress_version_confidence = None
        missing = missing_grade_scanners(coverage) if coverage["state"] != COVERAGE_UNREACHABLE else []
        challenged = REASON_CHALLENGE in coverage["reasons"] and coverage["state"] != COVERAGE_UNREACHABLE
        if challenged:
            # Only a challenge page was seen: what was "detected" on it says
            # nothing about the site (BitNinja serves decoy generator tags).
            scan.score = None
            scan.grade = GRADE_NOT_AVAILABLE
            scan.is_wordpress = scan.wordpress_detected = False
            scan.wp_version = scan.wordpress_version = "Unknown"
            scan.wp_version_source = scan.wordpress_version_source = None
            scan.wp_version_confidence = scan.wordpress_version_confidence = None
        if missing:
            # The checks behind most of the score never ran: the grade of the
            # findings collected would look better than the site deserves.
            scan.score = None
            scan.grade = GRADE_NOT_AVAILABLE
        if not scan.notes:
            note = "Partial scan"
            if challenged:
                note += f", {NOT_GRADED_NOTE} (the homepage answered with a bot-protection challenge)"
            elif missing:
                note += f", {NOT_GRADED_NOTE} ({', '.join(missing)} did not run)"
            note += ": " + "; ".join(sorted({f.title for f in partial}))
            if coverage["skipped_scanners"]:
                note += " (skipped: " + ", ".join(coverage["skipped_scanners"]) + ")"
            scan.notes = note
        elif challenged and NOT_GRADED_NOTE not in scan.notes:
            scan.notes = (f"Partial scan, {NOT_GRADED_NOTE} (the homepage answered with a bot-protection "
                          f"challenge). {scan.notes}")
        elif missing and NOT_GRADED_NOTE not in scan.notes:
            scan.notes = f"Partial scan, {NOT_GRADED_NOTE} ({', '.join(missing)} did not run). {scan.notes}"
    mark_scan_completed(scan)
    return scan


# ---------------------------------------------------------------------------
# 3. Persistence and side effects
# ---------------------------------------------------------------------------

def persist_completed_scan(scan: ScanResult) -> ScanResult:
    """Save a completed scan and run every post-scan step.

    Finding lifecycle processing is mandatory: without it findings get no
    fingerprint, SLA or priority and duplicate on every scan. The other
    steps are best effort and never fail the scan.
    """
    coverage = coverage_from_findings(scan.findings)
    scope = resolution_scope(scan.findings)
    repository.save_scan(scan)
    process_kwargs = {} if scope is None else {"resolution_scope": scope}
    processed = repository.process_scan_findings(
        scan_id=scan.id,
        tenant_id=scan.tenant_id,
        asset_id=scan.asset_id,
        raw_findings=list(scan.findings or []),
        **process_kwargs,
    )
    if isinstance(processed, list):
        scan.findings = processed

    if coverage["state"] == COVERAGE_UNREACHABLE or REASON_CHALLENGE in coverage["reasons"]:
        # The target never answered, or only with a bot-protection challenge: keep the asset's risk score, WordPress
        # tags/version and technology inventory from the last scan that saw
        # it, and do not compute a differential (every finding would look
        # "resolved").
        logger.warning(
            "[%s] Target %s unreachable or behind a challenge page: asset posture, inventory and "
            "open findings left unchanged",
            scan.id, scan.target_url,
        )
        _record_asset_scan_attempt(scan)
        notify_scan_findings(scan)
        return scan

    _record_asset_success(scan)
    if coverage["state"] == COVERAGE_COMPLETE:
        # A partial scan may have skipped the scanners that report themes,
        # plugins or the core version: removing those components would be
        # wrong, so the inventory is only synchronized after a full scan.
        _sync_technology_inventory(scan)
    trigger_post_scan_differential(scan.id, scan.tenant_id, scan.asset_id, log_ref=scan.id)
    notify_scan_findings(scan)
    return scan


def _record_asset_scan_attempt(scan: ScanResult) -> None:
    """Point the asset at its latest scan without touching its posture."""
    if not scan.asset_id:
        return
    try:
        asset = repository.get_asset(scan.asset_id, tenant_id=scan.tenant_id)
        if not asset:
            return
        repository.update_asset(
            asset.id, tenant_id=scan.tenant_id,
            last_scan_id=scan.id, last_scan_at=_now_iso(), last_scan_status="completed",
        )
    except Exception:
        logger.exception("[%s] Asset update failed for asset %s", scan.id, scan.asset_id)


def _record_asset_success(scan: ScanResult) -> None:
    if not scan.asset_id:
        return
    try:
        asset = repository.get_asset(scan.asset_id, tenant_id=scan.tenant_id)
        if not asset:
            return
        now_iso = _now_iso()
        updates: dict = {
            "last_scan_id": scan.id,
            "last_scan_at": now_iso,
            "last_scan_status": "completed",
            "last_successful_scan_at": now_iso,
            "consecutive_scan_failures": 0,
        }
        if scan.wordpress_detected or scan.is_wordpress:
            tags = {t.strip() for t in (asset.tags or "").split(",") if t.strip()}
            tags.add("wordpress")
            version = scan.wordpress_version or scan.wp_version
            if version and version not in ("Unknown", "Not WordPress"):
                tags.add(f"wp-{version}")
                updates["wp_version"] = version
            updates["tags"] = ", ".join(sorted(tags))
        if scan.score is not None:
            updates["risk_score"] = scan.score
        repository.update_asset(asset.id, tenant_id=scan.tenant_id, **updates)
    except Exception:
        logger.exception("[%s] Asset posture update failed for asset %s", scan.id, scan.asset_id)


def _sync_technology_inventory(scan: ScanResult) -> None:
    if not scan.asset_id:
        return
    try:
        from core.technology_inventory import sync_asset_technology_inventory

        sync_asset_technology_inventory(
            scan.tenant_id,
            scan.asset_id,
            scan.findings or [],
            is_wordpress=bool(scan.wordpress_detected or scan.is_wordpress),
            wp_version=scan.wordpress_version or scan.wp_version,
            wp_version_source=scan.wordpress_version_source or scan.wp_version_source,
            wp_version_confidence=scan.wordpress_version_confidence or scan.wp_version_confidence,
        )
    except Exception:
        logger.exception("[%s] Technology inventory sync failed for asset %s", scan.id, scan.asset_id)


def trigger_post_scan_differential(
    new_scan_id: str,
    tenant_id: str,
    asset_id: Optional[str],
    log_ref: str = "",
) -> None:
    """Differential against the previous completed scan of the same asset.

    Never raises: a differential failure must not affect the scan.
    """
    try:
        from core.differential import compute_scan_differential
        from core.repository import list_scans

        if not asset_id:
            logger.debug("[%s] Skipping differential: no asset_id on scan %s", log_ref, new_scan_id[:8])
            return

        prior_scans = list_scans(
            limit=5,
            filters={
                "asset_id": asset_id,
                "tenant_id": tenant_id,
                "status": ScanStatus.COMPLETED.value,
            },
        )
        # An unreachable scan (grade N/A) saw nothing: never a baseline.
        baseline_candidates = [
            s for s in prior_scans if s.id != new_scan_id and (s.grade or "") != GRADE_NOT_AVAILABLE
        ]
        if not baseline_candidates:
            logger.info(
                "[%s] No prior completed scan for asset %s: differential skipped (first scan).",
                log_ref, asset_id[:8],
            )
            return

        baseline_scan = baseline_candidates[0]
        diff = compute_scan_differential(
            baseline_scan_id=baseline_scan.id,
            new_scan_id=new_scan_id,
            tenant_id=tenant_id,
            asset_id=asset_id,
        )
        logger.info(
            "[%s] Post-scan differential complete: NEW=%d PERSISTING=%d RESOLVED=%d REOPENED=%d "
            "(baseline=%s, new=%s, complete=%s)",
            log_ref,
            diff.new_count, diff.persisting_count, diff.resolved_count, diff.reopened_count,
            baseline_scan.id[:8], new_scan_id[:8], diff.is_complete,
        )
    except Exception as exc:
        logger.warning(
            "[%s] Post-scan differential failed for scan %s (non-fatal): %s",
            log_ref, new_scan_id[:8], exc,
        )


def notify_scan_findings(scan: ScanResult) -> int:
    """Send "finding.created" for HIGH/CRITICAL findings first seen in this scan.

    Uses the tenant's enabled webhook/Slack/Teams integrations. Returns the
    number of findings notified. Never raises.
    """
    try:
        integrations = [
            i for i in repository.list_integrations(scan.tenant_id)
            if i.enabled and str(i.type).lower() in _NOTIFYING_INTEGRATION_TYPES
        ]
        if not integrations:
            return 0

        from core.notifications import dispatch_finding_notification

        notified = 0
        for f in scan.findings or []:
            if f.first_scan_id != scan.id or f.severity not in NOTIFY_SEVERITIES:
                continue
            dispatch_finding_notification(
                "finding.created",
                f,
                integrations,
                extra_context={"scan_id": scan.id, "target_url": scan.target_url},
            )
            notified += 1
        return notified
    except Exception:
        logger.exception("[%s] Scan notifications failed", scan.id)
        return 0


# ---------------------------------------------------------------------------
# 4. Failure
# ---------------------------------------------------------------------------

def record_scan_failure(
    scan_id: str,
    note: str,
    *,
    tenant_id: Optional[str] = None,
    job_id: Optional[str] = None,
    job_status: str = "failed",
    error_code: Optional[str] = None,
) -> None:
    """Move a scan (and its job) to a terminal failed state.

    A scan that is already terminal (e.g. cancelled by a user) is left as is.
    Never raises.
    """
    try:
        scan = repository.get_scan(scan_id, tenant_id=tenant_id) if tenant_id else repository.get_scan(scan_id)
        if scan is not None and scan.status in (ScanStatus.RUNNING, ScanStatus.PENDING):
            scan.status = ScanStatus.FAILED
            scan.notes = note[:500]
            scan.completed_at = _now_iso()
            repository.save_scan(scan)
            _record_asset_failure(scan)
    except Exception:
        logger.exception("[%s] Could not mark scan as failed", scan_id)

    try:
        if job_id is None:
            job = repository.get_scan_job_by_scan_id(scan_id)
            job_id = job.id if job else None
        if job_id:
            repository.mark_scan_job_status(
                job_id, job_status, error_code=error_code, error_message=note[:500],
            )
    except Exception:
        logger.exception("[%s] Could not mark scan job as failed", scan_id)


def _record_asset_failure(scan: ScanResult) -> None:
    if not scan.asset_id:
        return
    try:
        asset = repository.get_asset(scan.asset_id, tenant_id=scan.tenant_id)
        if not asset:
            return
        repository.update_asset(
            scan.asset_id,
            tenant_id=scan.tenant_id,
            last_scan_id=scan.id,
            last_scan_at=_now_iso(),
            last_scan_status="failed",
            consecutive_scan_failures=(getattr(asset, "consecutive_scan_failures", 0) or 0) + 1,
        )
    except Exception:
        logger.exception("[%s] Asset failure tracking failed for asset %s", scan.id, scan.asset_id)


def scan_job_cancelled(scan_id: str) -> bool:
    """True when the scan's job was cancelled (checked between scanner steps)."""
    try:
        job = repository.get_scan_job_by_scan_id(scan_id)
    except Exception:
        return False
    return bool(job) and getattr(job, "status", None) == "cancelled"


def recover_stale_local_scans(stale_threshold_seconds: int = 1800) -> int:
    """Fail local-backend scans whose job stopped heartbeating.

    The in-process runner heartbeats before every scanner; a job silent for
    longer than the threshold belongs to a process that died (restart,
    crash, OOM). Without this the scan would stay RUNNING forever.
    """
    recovered = 0
    try:
        stale = repository.find_stale_scan_jobs(stale_threshold_seconds=stale_threshold_seconds)
    except Exception:
        logger.exception("Stale scan lookup failed")
        return 0
    for job in stale:
        record_scan_failure(
            job.scan_id,
            "Failed: scan process stopped unexpectedly",
            tenant_id=job.tenant_id,
            job_id=job.id,
            error_code="STALE_LOCAL_SCAN",
        )
        recovered += 1
    if recovered:
        logger.warning("Recovered %d stale local scan(s)", recovered)
    return recovered
