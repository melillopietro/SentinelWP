"""Scan submission and history: single and batch scans, schedules, scan jobs,
reports, finding re-scan verification and POST /api/v1/scans.

Every route that dispatches a scan lives here, so the dispatch hooks
(``start_async_scan``, ``SCAN_EXECUTION_BACKEND``, the SSRF preflight) have a
single patch point: ``routes.scans``.
"""
import logging
from datetime import datetime, timedelta, timezone
from flask import render_template, request, redirect, url_for, session, flash, jsonify, send_file, abort, g
import io
from config import WSA_MAX_SCHEDULE_TARGETS, SCAN_EXECUTION_BACKEND
from core import repository
from routes.common import _serialize_scan_for_api
from core.models import ScanResult, ScanStatus, ScheduledScan, ScanAuthorization, ScanJob, ScanJobStatus
from core.authorization import login_required, analyst_required, verify_scan_authorization
from core.lifecycle import FindingStatus
from core.api_auth import require_scope
from core.risk_engine import compute_category_breakdown
from core.rate_limiter import rate_limiter
from core.csrf import csrf
from scanners.base import BaseScanner
from scanners.async_runner import start_async_scan, get_scan_progress
from scanners.orchestrator import SCAN_PROFILES
from scanners.batch_runner import run_batch
from reports.generator import (
    generate_html_report,
    generate_json_report,
    generate_excel_report,
    generate_pdf_report,
    generate_sarif_report,
)
from flask import current_app
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("scans", __name__)


def _reject_unsafe_scan_target_at_submission(
    tenant_id: str,
    target: str,
    scan_mode: str,
    *,
    asset_id: str = "",
    actor_user_id: str = "",
    actor_username: str = "",
) -> str | None:
    """
    Submission-time SSRF preflight (canonical scanner policy).
    Returns a client-safe error message when blocked; None when allowed.
    Worker-side enforcement remains mandatory (TOCTOU / DNS rebinding).
    """
    from core.scan_submission import validate_scan_target_for_submission

    allowed, message = validate_scan_target_for_submission(target)
    if allowed:
        return None
    try:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            action="scan_target_blocked",
            resource_type="asset",
            resource_id=asset_id or "",
            result="denied",
            metadata={"target_url": target, "scan_mode": scan_mode, "reason": message},
        )
    except Exception as exc:
        logger.warning("Could not persist scan_target_blocked audit event: %s", exc)
    return message


VALID_SCHEDULE_INTERVALS = (12, 24, 168)


# --- Routes: New Scan ---
@bp.route("/scan/new", methods=["GET", "POST"])
@analyst_required
def new_scan():
    tenant_id = session.get("tenant_id", "default-tenant")
    if request.method == "POST":
        ip = request.remote_addr or "127.0.0.1"
        if not current_app.config.get("TESTING"):
            allowed, retry_after = rate_limiter.is_allowed(f"scan:{ip}", max_requests=10, window_seconds=3600)
            if not allowed:
                flash(f"Scan rate limit reached. Retry in {retry_after} seconds.", "error")
                return render_template("new_scan.html"), 429

        target = request.form.get("target_url", "").strip()
        scan_mode = request.form.get("scan_mode", "passive").strip()
        if scan_mode not in SCAN_PROFILES:
            scan_mode = "passive"
        if not target:
            flash("Please enter a target URL.", "error")
            return render_template("new_scan.html")

        # Scan Authorization Guardrail Check
        # Accept both dedicated auto_authorize and the Operations launcher confirmation checkbox.
        auto_auth = (
            request.form.get("auto_authorize") == "1"
            or request.form.get("authorization_confirmed") in ("1", "yes", "on", "true")
        )
        is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)
        if not is_auth and auto_auth and asset:
            future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
            new_auth = ScanAuthorization(
                tenant_id=tenant_id,
                asset_id=asset.id,
                status="active",
                allowed_profiles="safe_active,full,passive,*",
                valid_from=datetime.now(timezone.utc).isoformat(),
                valid_until=future_iso,
                approved_by=session.get("username", "analyst"),
                notes="Auto-authorized at scan submission",
            )
            repository.save_scan_authorization(new_auth)
            repository.update_asset(
                asset.id,
                tenant_id=tenant_id,
                authorization_status="authorized",
                authorization_review_date=future_iso,
            )
            is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)

        if not is_auth:
            try:
                repository.log_audit_event(
                    tenant_id=tenant_id,
                    actor_user_id=session.get("user_id", ""),
                    actor_username=session.get("username", ""),
                    action="scan_denied",
                    resource_type="asset",
                    resource_id=asset.id if asset else "",
                    result="denied",
                    metadata={"target_url": target, "scan_mode": scan_mode, "reason": reason}
                )
            except Exception as e:
                logger.warning("Could not persist scan_denied audit event: %s", e)
            flash(reason, "error")
            return render_template("new_scan.html"), 403

        block_msg = _reject_unsafe_scan_target_at_submission(
            tenant_id,
            target,
            scan_mode,
            asset_id=asset.id if asset else "",
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
        )
        if block_msg:
            flash(block_msg, "error")
            return render_template("new_scan.html"), 400

        try:
            from core.models import ScanResult
            scan = ScanResult(
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                target_url=target,
                scan_mode=scan_mode,
                status=ScanStatus.PENDING,
                initiated_by=session.get("username", "analyst"),
            )
            repository.save_scan(scan)

            job = ScanJob(
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_id=scan.id,
                status=ScanJobStatus.QUEUED.value,
                requested_by=session.get("username", "analyst"),
                profile=scan_mode,
            )
            repository.create_scan_job(job)

            if SCAN_EXECUTION_BACKEND == "celery":
                from core.tasks.scan_tasks import run_scan_task
                task_res = run_scan_task.delay(job.id)
                job.task_id = task_res.id
                repository.update_scan_job(job)
            else:
                start_async_scan(
                    target,
                    initiated_by=session.get("username", ""),
                    scan_mode=scan_mode,
                    tenant_id=tenant_id,
                    asset_id=asset.id if asset else None,
                    scan_id=scan.id,
                )

            repository.log_audit_event(
                tenant_id=tenant_id,
                actor_user_id=session.get("user_id", ""),
                actor_username=session.get("username", ""),
                action="scan_job_queued",
                resource_type="scan_job",
                resource_id=job.id,
                result="success",
                metadata={"target_url": target, "scan_mode": scan_mode, "asset_id": asset.id if asset else "", "scan_id": scan.id}
            )
            flash(f"Scan queued ({scan_mode}). Monitoring live progress...", "success")
            return redirect(url_for("scan_detail", scan_id=scan.id))
        except Exception as e:
            flash(f"Scan failed: {str(e)[:200]}", "error")
    return render_template("new_scan.html")


# --- Routes: Batch Scan ---
@bp.route("/scan/batch", methods=["GET", "POST"])
@analyst_required
def batch_scan():
    tenant_id = session.get("tenant_id", "default-tenant")
    if request.method == "POST":
        targets_raw = request.form.get("targets", "").strip()
        scan_mode = request.form.get("scan_mode", "passive").strip()
        if scan_mode not in SCAN_PROFILES:
            scan_mode = "passive"
        targets = [t.strip() for t in targets_raw.splitlines() if t.strip()]
        if not targets:
            flash("Enter at least one target URL.", "error")
            return render_template("batch_scan.html")

        # Scan Authorization Guardrail for batch
        auto_auth = (
            request.form.get("auto_authorize") == "1"
            or request.form.get("authorization_confirmed") in ("1", "yes", "on", "true")
        )
        for t in targets:
            is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)
            if not is_auth and auto_auth and asset:
                future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
                new_auth = ScanAuthorization(
                    tenant_id=tenant_id,
                    asset_id=asset.id,
                    status="active",
                    allowed_profiles="safe_active,full,passive,*",
                    valid_from=datetime.now(timezone.utc).isoformat(),
                    valid_until=future_iso,
                    approved_by=session.get("username", "analyst"),
                    notes="Auto-authorized at batch scan submission",
                )
                repository.save_scan_authorization(new_auth)
                repository.update_asset(
                    asset.id,
                    tenant_id=tenant_id,
                    authorization_status="authorized",
                    authorization_review_date=future_iso,
                )
                is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)

            if not is_auth:
                try:
                    repository.log_audit_event(
                        tenant_id=tenant_id,
                        actor_user_id=session.get("user_id", ""),
                        actor_username=session.get("username", ""),
                        action="scan_denied",
                        resource_type="asset",
                        resource_id=asset.id if asset else "",
                        result="denied",
                        metadata={"target_url": t, "scan_mode": scan_mode, "reason": reason}
                    )
                except Exception as e:
                    logger.warning("Could not persist scan_denied audit event: %s", e)
                flash(f"Target '{t}' blocked by guardrail: {reason}", "error")
                return render_template("batch_scan.html"), 403

        try:
            job = run_batch(
                targets,
                initiated_by=session.get("username", ""),
                scan_mode=scan_mode,
                tenant_id=tenant_id
            )
            repository.log_audit_event(
                tenant_id=tenant_id,
                actor_user_id=session.get("user_id", ""),
                actor_username=session.get("username", ""),
                action="batch_scan_started",
                resource_type="batch",
                result="success",
                metadata={"targets_count": len(targets), "scan_mode": scan_mode}
            )
            flash(f"Batch completed ({scan_mode}): {job.completed} successful, {job.failed} failed.", "success")
            return redirect(url_for("scan_history"))
        except Exception as e:
            flash(f"Batch failed: {str(e)[:200]}", "error")
    return render_template("batch_scan.html")


@bp.route("/scans")
@login_required
def scan_history():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "tenant_id": tenant_id,
        "target_url": request.args.get("target_url", "").strip(),
        "status": request.args.get("status", "").strip(),
        "scan_mode": request.args.get("scan_mode", "").strip(),
        "grade": request.args.get("grade", "").strip(),
        "is_wordpress": request.args.get("is_wordpress", "").strip(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
    }
    scans = repository.list_scans(limit=200, filters=filters)
    active_tab = request.args.get("tab", "history")
    schedules_list = []
    assets_list = []
    try:
        schedules_list = repository.list_scheduled_scans(tenant_id=tenant_id)
        assets_list = repository.list_assets(tenant_id=tenant_id)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    return render_template(
        "scan_history.html",
        scans=scans,
        filters=filters,
        active_tab=active_tab,
        schedules=schedules_list,
        assets=assets_list
    )


# --- Routes: Scan Detail ---
@bp.route("/scan/<scan_id>")
@login_required
def scan_detail(scan_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)
    job = repository.get_scan_job_by_scan_id(scan_id, tenant_id=tenant_id)
    breakdown = compute_category_breakdown(scan.findings) if scan.findings else {}
    from core.presentation import category_bars, findings_by_priority, scan_summary, software_inventory
    from core.scan_history import build_history, sparkline, trend_label
    summary = scan_summary(scan)
    status = getattr(scan.status, "value", scan.status)
    history = build_history(scan) if status == "completed" else None
    priority_of = {f.id: g["code"] for g in findings_by_priority(summary["actions"]) for f in g["findings"]}
    return render_template("scan_detail.html", scan=scan, job=job, breakdown=breakdown,
                           coverage=summary["coverage"], summary=summary,
                           category_bars=category_bars(breakdown),
                           history=history, spark=sparkline(history["points"]) if history else None,
                           trend_label=trend_label, priority_of=priority_of,
                           inventory=software_inventory(scan) if status == "completed" else None)


# --- Routes: Delete Scan ---
@bp.route("/scan/<scan_id>/delete", methods=["POST"])
@analyst_required
def delete_scan(scan_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)
    repository.delete_scan(scan_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_deleted",
        resource_type="scan",
        resource_id=scan_id,
        metadata={"target_url": scan.target_url}
    )
    flash("Scan deleted.", "success")
    return redirect(url_for("scan_history"))


# --- Routes: Schedules ---
@bp.route("/schedules")
@login_required
def schedules():
    return redirect(url_for("scan_history", tab="schedules"))


@bp.route("/schedule/create", methods=["POST"])
@analyst_required
def create_schedule():
    tenant_id = session.get("tenant_id", "default-tenant")
    raw_targets = request.form.get("targets", "").strip()
    if not raw_targets:
        # Fallback to backward-compatible target_url
        raw_targets = request.form.get("target_url", "").strip()

    if not raw_targets:
        flash("Target URL is required.", "error")
        return redirect(url_for("schedules"))

    # Validate frequency interval
    try:
        raw_interval = request.form.get("interval_hours", "24")
        interval_hours = int(raw_interval)
        if interval_hours not in VALID_SCHEDULE_INTERVALS:
            flash(
                f"Invalid frequency interval '{raw_interval}'. Allowed intervals: "
                f"{', '.join(str(i) for i in VALID_SCHEDULE_INTERVALS)} hours.",
                "error"
            )
            return redirect(url_for("schedules"))
    except (ValueError, TypeError):
        flash("Frequency interval must be a valid integer.", "error")
        return redirect(url_for("schedules"))

    # Validate scan mode (fail-closed)
    scan_mode = request.form.get("scan_mode", "safe-active").strip().lower()
    if scan_mode not in SCAN_PROFILES:
        flash(f"Invalid scan mode '{scan_mode}'. Must be one of: {', '.join(SCAN_PROFILES.keys())}.", "error")
        return redirect(url_for("schedules"))

    # Parse and normalize targets
    lines = raw_targets.splitlines()
    candidate_targets = []
    for line in lines:
        cleaned = line.strip()
        if not cleaned:
            continue
        if not cleaned.startswith("http://") and not cleaned.startswith("https://"):
            cleaned = "https://" + cleaned
        cleaned = cleaned.rstrip("/")
        if cleaned not in candidate_targets:
            candidate_targets.append(cleaned)

    if not candidate_targets:
        flash("No valid target URLs provided.", "error")
        return redirect(url_for("schedules"))

    # Limit check: WSA_MAX_SCHEDULE_TARGETS
    if len(candidate_targets) > WSA_MAX_SCHEDULE_TARGETS:
        flash(
            f"Batch exceeds maximum limit of {WSA_MAX_SCHEDULE_TARGETS} targets "
            f"(submitted {len(candidate_targets)}). Schedule creation rejected.",
            "error"
        )
        return redirect(url_for("schedules"))

    # Centralized Target Validation (SSRF protection) — Fail Closed across entire batch
    invalid_targets = []
    for t in candidate_targets:
        valid, msg = BaseScanner.validate_target(t)
        if not valid:
            invalid_targets.append(f"{t} ({msg})")

    if invalid_targets:
        flash(f"Schedule not created. Invalid target(s): {', '.join(invalid_targets)}", "error")
        return redirect(url_for("schedules"))

    # Ensure asset association for each scheduled target within tenant
    target_assets = {}
    for t in candidate_targets:
        try:
            asset = repository.ensure_asset_for_target(tenant_id, t)
            target_assets[t] = asset
        except Exception:
            target_assets[t] = None

    # SWP-08: Safe Active / Full schedules require the same authorization as immediate scans.
    auto_auth = (
        request.form.get("auto_authorize") == "1"
        or request.form.get("authorization_confirmed") in ("1", "yes", "on", "true")
    )
    unauthorized_targets = []
    for t in candidate_targets:
        is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)
        if not is_auth and auto_auth and asset:
            future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
            new_auth = ScanAuthorization(
                tenant_id=tenant_id,
                asset_id=asset.id,
                status="active",
                allowed_profiles="safe_active,full,passive,*",
                valid_from=datetime.now(timezone.utc).isoformat(),
                valid_until=future_iso,
                approved_by=session.get("username", "analyst"),
                notes="Auto-authorized at schedule creation",
            )
            repository.save_scan_authorization(new_auth)
            repository.update_asset(
                asset.id,
                tenant_id=tenant_id,
                authorization_status="authorized",
                authorization_review_date=future_iso,
            )
            is_auth, reason, asset = verify_scan_authorization(tenant_id, t, scan_mode)
        if not is_auth:
            unauthorized_targets.append(f"{t} ({reason})")
        elif asset:
            target_assets[t] = asset

    if unauthorized_targets:
        flash(
            "Schedule not created. Authorization required for Safe Active/Full profiles: "
            + "; ".join(unauthorized_targets[:5]),
            "error",
        )
        return redirect(url_for("schedules"))

    # Duplicate prevention against existing schedules in database
    existing_schedules = repository.list_scheduled_scans(tenant_id=tenant_id)
    existing_set = {
        (s.target_url.rstrip("/"), s.scan_mode, s.interval_hours)
        for s in existing_schedules
    }

    created_count = 0
    skipped_count = 0
    now_iso = datetime.now(timezone.utc).isoformat()

    for t in candidate_targets:
        sched_key = (t, scan_mode, interval_hours)
        if sched_key in existing_set:
            skipped_count += 1
            continue

        asset = target_assets.get(t)
        sched = ScheduledScan(
            target_url=t,
            scan_mode=scan_mode,
            interval_hours=interval_hours,
            created_by=session.get("username", "admin"),
            next_run_at=now_iso,
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
        )
        repository.save_scheduled_scan(sched)
        existing_set.add(sched_key)
        created_count += 1

    if created_count > 0:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="schedule_created",
            resource_type="schedule",
            result="success",
            metadata={"created_count": created_count, "scan_mode": scan_mode, "interval_hours": interval_hours}
        )

    if created_count == 0 and skipped_count > 0:
        flash("No schedules created: all submitted targets already exist.", "warning")
    elif skipped_count > 0:
        flash(f"Created {created_count} scheduled scan(s). Skipped {skipped_count} duplicate schedule(s).", "success")
    else:
        flash(f"Created {created_count} scheduled scan(s).", "success")

    return redirect(url_for("schedules"))


@bp.route("/schedule/<sched_id>/delete", methods=["POST"])
@analyst_required
def delete_schedule(sched_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    sched = repository.get_scheduled_scan(sched_id, tenant_id=tenant_id)
    if not sched:
        abort(404)

    repository.delete_scheduled_scan(sched_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="schedule_deleted",
        resource_type="schedule",
        resource_id=sched_id,
        metadata={"target_url": sched.target_url}
    )
    flash("Scheduled scan deleted.", "success")
    return redirect(url_for("schedules"))


# --- Routes: Export CSV ---
@bp.route("/scans/export/csv")
@login_required
def export_scans_csv():
    import csv
    from core.presentation import software_inventory, technology_stack
    from core.scan_coverage import scan_coverage
    from reports.generator import _sanitize_cell, _wp_label
    tenant_id = session.get("tenant_id", "default-tenant")
    scans = repository.list_scans(limit=1000, filters={"tenant_id": tenant_id})

    output = io.StringIO()
    writer = csv.writer(output, delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)

    writer.writerow([
        "Scan ID", "Target URL", "WHOIS Info", "Technology Stack", "WordPress Version",
        "Detected Plugins", "Findings (Titles)", "Score", "Grade", "Status", "Started At"
    ])

    def _component(c) -> str:
        name = c.get("slug") or c.get("name") or ""
        return f"{name} {c['version']}" if c.get("version") else name

    for s in scans:
        findings = repository.get_findings_for_scan(s.id, tenant_id=tenant_id)
        findings_str = "; ".join([f.title for f in findings]) if findings else "None"
        inventory = software_inventory(s, findings)
        stack = technology_stack(inventory, scan_coverage(s, findings)["site_state"])["text"]
        # WordPress plugins, then Joomla/Drupal/Magento/PrestaShop extensions.
        components = [_component(c) for c in
                      (inventory.get("plugins") or []) + (inventory.get("extensions") or [])]
        plugins = "; ".join(c for c in components if c) or "None"

        writer.writerow([
            _sanitize_cell(str(s.id)),
            _sanitize_cell(str(s.target_url)),
            _sanitize_cell(str(s.whois_info or "N/A")),
            _sanitize_cell(stack),
            _sanitize_cell(_wp_label(s, version=True)),
            _sanitize_cell(plugins),
            _sanitize_cell(findings_str),
            s.score if s.score is not None else "N/A",
            s.grade or "N/A",
            s.status.value if hasattr(s.status, "value") else str(s.status),
            _sanitize_cell(str(s.started_at))
        ])

    output.seek(0)
    filename = f"SentinelWP_Scans_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8-sig')),
        mimetype="text/csv",
        as_attachment=True,
        download_name=filename
    )


# --- Routes: Reports ---
@bp.route("/scan/<scan_id>/report/<fmt>")
@login_required
def download_report(scan_id, fmt):
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)
    if fmt == "html":
        html = generate_html_report(scan)
        return send_file(
            io.BytesIO(html.encode("utf-8")),
            mimetype="text/html",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.html"
        )
    elif fmt == "json":
        j = generate_json_report(scan)
        return send_file(
            io.BytesIO(j.encode("utf-8")),
            mimetype="application/json",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.json"
        )
    elif fmt == "sarif":
        sarif = generate_sarif_report(scan)
        return send_file(
            io.BytesIO(sarif.encode("utf-8")),
            mimetype="application/json",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.sarif"
        )
    elif fmt == "excel":
        data = generate_excel_report(scan)
        return send_file(
            io.BytesIO(data),
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.xlsx"
        )
    elif fmt == "pdf":
        data = generate_pdf_report(scan)
        return send_file(
            io.BytesIO(data),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"sentinelwp-report-{scan_id[:8]}.pdf"
        )
    abort(400)


# --- API Endpoints ---
@bp.route("/api/scan/<scan_id>/status")
@login_required
def api_scan_status(scan_id):
    """Return live persistent progress for a scan (0-100%, current step, status)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)

    job = repository.get_scan_job_by_scan_id(scan_id, tenant_id=tenant_id)
    if job:
        return jsonify({
            "scan_id": scan.id,
            "job_id": job.id,
            "status": job.status,
            "progress": job.progress_percent,
            "current_step": job.current_step,
            "attempt": job.attempt,
            "queued_at": job.queued_at,
            "started_at": job.started_at,
            "completed_at": job.completed_at,
            "error_code": job.error_code,
            "error_message": job.error_message,
        })
    return jsonify(get_scan_progress(scan_id))


@bp.route("/api/scan", methods=["POST"])
@analyst_required
def api_scan():
    tenant_id = session.get("tenant_id", "default-tenant")
    ip = request.remote_addr or "127.0.0.1"
    allowed, retry_after = rate_limiter.is_allowed(f"api_scan:{ip}", max_requests=10, window_seconds=3600)
    if not allowed:
        return jsonify({"error": f"Rate limit reached. Retry in {retry_after} seconds."}), 429

    data = request.get_json() or {}
    target = data.get("target_url", "").strip()
    scan_mode = data.get("scan_mode", "passive").strip()
    if not target:
        return jsonify({"error": "target_url required"}), 400

    is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)
    if not is_auth:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="scan_denied",
            resource_type="asset",
            resource_id=asset.id if asset else "",
            result="denied",
            metadata={"target_url": target, "scan_mode": scan_mode, "reason": reason}
        )
        return jsonify({"error": reason}), 403

    block_msg = _reject_unsafe_scan_target_at_submission(
        tenant_id,
        target,
        scan_mode,
        asset_id=asset.id if asset else "",
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
    )
    if block_msg:
        return jsonify({"error": block_msg, "code": "TARGET_BLOCKED"}), 400

    try:
        from core.models import ScanResult
        scan = ScanResult(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            target_url=target,
            scan_mode=scan_mode,
            status=ScanStatus.PENDING,
            initiated_by=session.get("username", "api"),
        )
        repository.save_scan(scan)

        job = ScanJob(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            scan_id=scan.id,
            status=ScanJobStatus.QUEUED.value,
            requested_by=session.get("username", "api"),
            profile=scan_mode,
        )
        repository.create_scan_job(job)

        if SCAN_EXECUTION_BACKEND == "celery":
            from core.tasks.scan_tasks import run_scan_task
            task_res = run_scan_task.delay(job.id)
            job.task_id = task_res.id
            repository.update_scan_job(job)
        else:
            start_async_scan(
                target,
                initiated_by=session.get("username", "api"),
                scan_mode=scan_mode,
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_id=scan.id,
            )

        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="scan_job_queued",
            resource_type="scan_job",
            resource_id=job.id,
            result="success",
            metadata={"target_url": target, "scan_mode": scan_mode, "scan_id": scan.id}
        )
        return jsonify({
            "scan_id": scan.id,
            "job_id": job.id,
            "status": "queued",
            "scan_mode": scan_mode,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# --- ScanJob Lifecycle & Cancellation Endpoints ---
@bp.route("/scan-job/<job_id>/cancel", methods=["POST"])
@analyst_required
def cancel_scan_job(job_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    job = repository.get_scan_job(job_id, tenant_id=tenant_id)
    if not job:
        abort(404)

    if job.task_id:
        try:
            from core.tasks.celery_app import celery_app
            celery_app.control.revoke(job.task_id, terminate=True)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    repository.mark_scan_job_status(job.id, ScanJobStatus.CANCELLED.value)
    scan = repository.get_scan(job.scan_id, tenant_id=tenant_id)
    if scan:
        scan.status = ScanStatus.FAILED
        scan.notes = "Scan cancelled by user."
        scan.completed_at = datetime.now(timezone.utc).isoformat()
        repository.save_scan(scan)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_job_cancelled",
        resource_type="scan_job",
        resource_id=job.id,
        result="success",
        metadata={"scan_id": job.scan_id}
    )

    if request.is_json:
        return jsonify({"status": "cancelled", "job_id": job.id})
    flash("Scan execution cancelled.", "success")
    return redirect(url_for("scan_detail", scan_id=job.scan_id))


@bp.route("/scan-job/<job_id>/retry", methods=["POST"])
@analyst_required
def retry_scan_job(job_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    job = repository.get_scan_job(job_id, tenant_id=tenant_id)
    if not job:
        abort(404)

    scan = repository.get_scan(job.scan_id, tenant_id=tenant_id)
    if not scan:
        abort(404)

    # Re-validate authorization for safe_active
    if scan.scan_mode == "safe-active":
        is_auth, reason, _ = verify_scan_authorization(tenant_id, scan.target_url, scan.scan_mode)
        if not is_auth:
            flash(f"Cannot retry scan: {reason}", "error")
            return redirect(url_for("scan_detail", scan_id=scan.id)), 403

    job.attempt += 1
    job.status = ScanJobStatus.QUEUED.value
    job.error_code = None
    job.error_message = None
    job.progress_percent = 0
    job.current_step = "Retrying"
    repository.update_scan_job(job)

    scan.status = ScanStatus.RUNNING
    repository.save_scan(scan)

    if SCAN_EXECUTION_BACKEND == "celery":
        from core.tasks.scan_tasks import run_scan_task
        task_res = run_scan_task.delay(job.id)
        job.task_id = task_res.id
        repository.update_scan_job(job)
    else:
        start_async_scan(
            scan.target_url,
            initiated_by=session.get("username", ""),
            scan_mode=scan.scan_mode,
            tenant_id=tenant_id,
            asset_id=scan.asset_id,
            scan_id=scan.id,
        )

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_job_retry",
        resource_type="scan_job",
        resource_id=job.id,
        result="success",
        metadata={"scan_id": scan.id, "attempt": job.attempt}
    )

    flash("Scan job queued for retry.", "success")
    return redirect(url_for("scan_detail", scan_id=scan.id))


@bp.route("/api/scans")
@login_required
def api_scans():
    tenant_id = session.get("tenant_id", "default-tenant")
    scans = repository.list_scans(limit=100, filters={"tenant_id": tenant_id})
    return jsonify([{
        "id": s.id,
        "target_url": s.target_url,
        "score": s.score,
        "grade": s.grade,
        "status": s.status.value if hasattr(s.status, "value") else s.status,
        "scan_mode": s.scan_mode,
        "started_at": s.started_at,
    } for s in scans])


@bp.route("/finding/<finding_id>/verify", methods=["POST"])
@analyst_required
def verify_finding(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    # Re-scan the target the finding came from: its asset, else its original
    # scan. Never fall back to an unrelated host.
    asset = repository.get_asset(finding.asset_id, tenant_id=tenant_id) if finding.asset_id else None
    target_url = asset.canonical_url if asset and asset.canonical_url else ""
    if not target_url and finding.scan_id:
        origin_scan = repository.get_scan(finding.scan_id, tenant_id=tenant_id)
        target_url = origin_scan.target_url if origin_scan else ""
    if not target_url:
        flash("Cannot verify: this finding has no asset or source scan to re-scan.", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 400

    is_auth, reason, _ = verify_scan_authorization(tenant_id, target_url, "passive")
    if not is_auth:
        flash(f"Cannot verify: {reason}", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 403

    block_msg = _reject_unsafe_scan_target_at_submission(
        tenant_id,
        target_url,
        "passive",
        asset_id=finding.asset_id or "",
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
    )
    if block_msg:
        flash(block_msg, "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 400

    if finding.status not in (FindingStatus.VERIFICATION_PENDING.value, FindingStatus.VERIFIED.value):
        try:
            repository.transition_finding_status(
                finding_id=finding.id,
                new_status=FindingStatus.VERIFICATION_PENDING.value,
                actor_user_id=session.get("user_id", "analyst"),
                tenant_id=tenant_id,
                comment="Verification scan dispatched"
            )
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    scan = ScanResult(
        tenant_id=tenant_id,
        asset_id=finding.asset_id,
        target_url=target_url,
        scan_mode="passive",
        status=ScanStatus.PENDING,
        initiated_by=session.get("username", "analyst"),
    )
    repository.save_scan(scan)

    job = ScanJob(
        tenant_id=tenant_id,
        asset_id=finding.asset_id,
        scan_id=scan.id,
        status=ScanJobStatus.QUEUED.value,
        requested_by=session.get("username", "analyst"),
        profile="passive",
    )
    repository.create_scan_job(job)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", "analyst"),
        action="verification_requested",
        resource_type="finding",
        resource_id=finding.id,
        metadata={"target_url": target_url, "scan_id": scan.id, "job_id": job.id}
    )

    if SCAN_EXECUTION_BACKEND == "celery":
        from core.tasks.scan_tasks import run_scan_task
        task_res = run_scan_task.delay(job.id)
        job.task_id = task_res.id
        repository.update_scan_job(job)
    else:
        start_async_scan(target_url, initiated_by=session.get("username", ""), scan_mode="passive", tenant_id=tenant_id, asset_id=finding.asset_id, scan_id=scan.id)

    flash("Verification scan job dispatched. Live results will verify remediation.", "success")
    return redirect(url_for("finding_detail", finding_id=finding_id))


@bp.route("/api/v1/scans", methods=["POST"])
@csrf.exempt
@require_scope("scans:run")
def api_v1_create_scan():
    """
    Create a passive (default) or safe-active scan for a target URL.

    Body JSON:
      target_url (required)
      scan_mode: passive | safe-active (default: passive)
      wait: bool — if true, poll until completed/failed (max wait_seconds)
      wait_seconds: int (default 90, max 300)

    Auth: Bearer API key with scope scans:run (or admin), or analyst/admin session.
    Safe-active requires an active ScanAuthorization on the asset.
    """
    tenant_id = g.tenant_id
    data = request.get_json(silent=True) or {}
    target = (data.get("target_url") or data.get("url") or "").strip()
    scan_mode = (data.get("scan_mode") or "passive").strip().lower().replace("_", "-")
    if scan_mode not in ("passive", "safe-active"):
        return jsonify({
            "error": "scan_mode must be 'passive' or 'safe-active'",
            "code": "INVALID_SCAN_MODE",
        }), 400
    if not target:
        return jsonify({"error": "target_url required", "code": "MISSING_TARGET"}), 400

    ip = request.remote_addr or "127.0.0.1"
    allowed, retry_after = rate_limiter.is_allowed(f"api_v1_scan:{tenant_id}:{ip}", max_requests=20, window_seconds=3600)
    if not allowed:
        return jsonify({"error": f"Rate limit reached. Retry in {retry_after} seconds."}), 429

    is_auth, reason, asset = verify_scan_authorization(tenant_id, target, scan_mode)
    if not is_auth:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=getattr(g, "user_id", ""),
            actor_username=str(getattr(g, "user_id", "api")),
            action="scan_denied",
            resource_type="asset",
            resource_id=asset.id if asset else "",
            result="denied",
            metadata={"target_url": target, "scan_mode": scan_mode, "reason": reason, "via": "api_v1"},
        )
        return jsonify({"error": reason, "code": "SCAN_UNAUTHORIZED"}), 403

    actor = str(getattr(g, "user_id", "api"))
    block_msg = _reject_unsafe_scan_target_at_submission(
        tenant_id,
        target,
        scan_mode,
        asset_id=asset.id if asset else "",
        actor_user_id=actor,
        actor_username=actor,
    )
    if block_msg:
        return jsonify({"error": block_msg, "code": "TARGET_BLOCKED"}), 400

    try:
        from core.models import ScanResult
        scan = ScanResult(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            target_url=target,
            scan_mode=scan_mode,
            status=ScanStatus.PENDING,
            initiated_by=actor,
        )
        repository.save_scan(scan)

        job = ScanJob(
            tenant_id=tenant_id,
            asset_id=asset.id if asset else None,
            scan_id=scan.id,
            status=ScanJobStatus.QUEUED.value,
            requested_by=actor,
            profile=scan_mode,
        )
        repository.create_scan_job(job)

        if SCAN_EXECUTION_BACKEND == "celery":
            from core.tasks.scan_tasks import run_scan_task
            task_res = run_scan_task.delay(job.id)
            job.task_id = task_res.id
            repository.update_scan_job(job)
        else:
            start_async_scan(
                target,
                initiated_by=actor,
                scan_mode=scan_mode,
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_id=scan.id,
            )

        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=actor,
            actor_username=actor,
            action="scan_job_queued",
            resource_type="scan_job",
            resource_id=job.id,
            result="success",
            metadata={"target_url": target, "scan_mode": scan_mode, "scan_id": scan.id, "via": "api_v1"},
        )

        wait = bool(data.get("wait"))
        if wait:
            import time
            wait_seconds = min(int(data.get("wait_seconds") or 90), 300)
            deadline = time.time() + wait_seconds
            terminal = {
                ScanStatus.COMPLETED.value if hasattr(ScanStatus.COMPLETED, "value") else "completed",
                ScanStatus.FAILED.value if hasattr(ScanStatus.FAILED, "value") else "failed",
                "completed", "failed", "CANCELLED", "cancelled",
            }
            while time.time() < deadline:
                time.sleep(1.0)
                current = repository.get_scan(scan.id, tenant_id=tenant_id)
                if not current:
                    break
                st = current.status.value if hasattr(current.status, "value") else str(current.status)
                if st.lower() in {t.lower() for t in terminal}:
                    findings = repository.get_findings_for_scan(scan.id, tenant_id=tenant_id)
                    payload = _serialize_scan_for_api(current, findings)
                    payload["job_id"] = job.id
                    payload["waited"] = True
                    return jsonify(payload)

        return jsonify({
            "scan_id": scan.id,
            "job_id": job.id,
            "status": "queued",
            "scan_mode": scan_mode,
            "target_url": target,
            "asset_id": asset.id if asset else None,
            "status_url": f"/api/v1/scans/{scan.id}",
        }), 202
    except Exception as e:
        logger.exception("api_v1_create_scan failed")
        return jsonify({"error": str(e)}), 500
