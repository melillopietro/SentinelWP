"""Findings workspace: list, detail, triage, bulk actions, remediation,
risk acceptance and ticketing routes."""
import logging
from datetime import datetime, timedelta, timezone
from flask import render_template, request, redirect, url_for, session, flash, abort
from core import repository
from core.finding_query import normalize_sort, parse_page_args
from core.models import FindingComment, Remediation, RiskAcceptance
from core.authorization import login_required, analyst_required, admin_required
from core.lifecycle import (
    FindingStatus,
    InvalidStateTransitionError,
    OptimisticLockError,
    FalsePositiveJustificationError,
)
from core.integrations import ticketing
from core.integrations.http import IntegrationError
from routes.common import (
    _audit_ticketing,
    _is_workflow_only_status,
    _tenant_user_names,
    humanize,
)
from routes.blueprint import LegacyEndpointBlueprint

bp = LegacyEndpointBlueprint("findings", __name__)


FINDINGS_TABS = ("all", "critical", "remediation", "sla", "exceptions")


# Statuses offered by the /findings Status filter (FindingStatus values a triager acts on).
FINDING_STATUS_FILTERS = (
    FindingStatus.OPEN.value, FindingStatus.IN_PROGRESS.value, FindingStatus.REMEDIATED.value,
    FindingStatus.VERIFIED.value, FindingStatus.CLOSED.value, FindingStatus.RISK_ACCEPTED.value,
    FindingStatus.FALSE_POSITIVE.value,
)


FINDING_SEVERITY_FILTERS = ("critical", "high", "medium", "low", "info")


SLA_STATUS_FILTERS = ("ON_TRACK", "WARNING", "BREACHED", "PAUSED", "NOT_APPLICABLE")


# Bulk actions on /findings: only plain workflow moves, never governance states.
BULK_FINDING_STATUSES = (FindingStatus.IN_PROGRESS.value, FindingStatus.REMEDIATED.value)


def _enum_arg(name: str, allowed, upper: bool = True):
    """A query arg restricted to an allow-list; anything else is ignored."""
    raw = (request.args.get(name) or "").strip()
    if not raw:
        return None
    value = raw.upper() if upper else raw.lower()
    return value if value in allowed else None


BULK_FINDING_LIMIT = 200


def _safe_findings_return(value: str) -> str:
    """Only allow returning to the /findings page itself (no open redirect)."""
    value = (value or "").strip()
    list_path = url_for("findings_list")
    if value.startswith(list_path) and not value.startswith("//") and "\\" not in value:
        rest = value[len(list_path):]
        if rest == "" or rest.startswith("?"):
            return value
    return list_path


# --- Routes: Finding Actions ---
@bp.route("/finding/<finding_id>/edit", methods=["POST"])
@analyst_required
def edit_finding(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    allowed = {}
    for k in ("title", "description", "severity", "remediation", "reference"):
        val = request.form.get(k)
        if val is not None:
            allowed[k] = val.strip()
    if allowed:
        repository.update_finding(finding_id, tenant_id=tenant_id, **allowed)
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="finding_edited",
            resource_type="finding",
            resource_id=finding_id,
            metadata={"updates": list(allowed.keys())}
        )
    flash("Finding updated.", "success")
    return redirect(request.referrer or url_for("scan_history"))


@bp.route("/finding/<finding_id>/delete", methods=["POST"])
@analyst_required
def delete_finding(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    repository.delete_finding(finding_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="finding_deleted",
        resource_type="finding",
        resource_id=finding_id,
        metadata={"title": finding.title}
    )
    flash("Finding deleted.", "success")
    return redirect(request.referrer or url_for("scan_history"))


@bp.route("/findings")
@login_required
def findings_list():
    tenant_id = session.get("tenant_id", "default-tenant")
    active_tab = request.args.get("tab", "all")
    if active_tab not in FINDINGS_TABS:
        active_tab = "all"
    filters = {
        "status": _enum_arg("status", FINDING_STATUS_FILTERS),
        "severity": _enum_arg("severity", FINDING_SEVERITY_FILTERS, upper=False),
        "priority_band": _enum_arg("priority_band", ("P1", "P2", "P3", "P4")),
        "sla_status": _enum_arg("sla_status", SLA_STATUS_FILTERS),
        "asset_id": request.args.get("asset_id") or None,
        "search": (request.args.get("search") or "").strip()[:200] or None,
        "kev": True if request.args.get("kev") == "1" else None,
        "created_after": request.args.get("created_after") or None,
        "category": request.args.get("category") or None,
    }
    # The "Critical & High (P1 / KEV)" tab shows exactly what its label says:
    # critical or high severity, P1 priority band, or CISA KEV. An explicit
    # severity filter (e.g. the dashboard "Critical Findings" drill-down,
    # ?tab=critical&severity=critical) narrows it further.
    if active_tab == "critical":
        filters["urgent"] = True
    # Convenience: ?window=24h → findings created in last 24 hours
    if request.args.get("window") == "24h" and not filters.get("created_after"):
        filters["created_after"] = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()

    page, page_size = parse_page_args(request.args)
    sort, direction = normalize_sort(request.args.get("sort"), request.args.get("dir"))

    findings, total_count = repository.list_findings(
        tenant_id, filters=filters, page=page, page_size=page_size, sort=sort, direction=direction
    )
    total_pages = max(1, (total_count + page_size - 1) // page_size)

    remediations = []
    total_remediations = 0
    in_progress_count = 0
    pending_verification_count = 0
    completed_remediations_count = 0

    sla_policies = []
    sla_snapshots = []
    sla_counts = {}

    risk_acceptances = []

    try:
        if active_tab in ("remediation", "all"):
            remediations = repository.list_remediations(tenant_id)
            total_remediations = len(remediations)
            in_progress_count = sum(1 for r in remediations if r.status == "IN_PROGRESS")
            pending_verification_count = sum(1 for r in remediations if r.verification_status == "pending")
            completed_remediations_count = sum(1 for r in remediations if r.status == "COMPLETED")

        if active_tab in ("sla", "all"):
            sla_policies = repository.list_sla_policies(tenant_id)
            sla_snapshots = repository.get_daily_risk_snapshots(tenant_id, days=30)
            sla_counts = repository.count_findings_by(tenant_id, "sla_status")

        if active_tab in ("exceptions", "all"):
            risk_acceptances = repository.list_risk_acceptances(tenant_id)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    try:
        asset_labels = repository.get_asset_labels(tenant_id, [f.asset_id for f in findings])
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
        asset_labels = {}
    try:
        finding_titles = repository.get_finding_titles(
            tenant_id,
            [r.finding_id for r in remediations] + [ra.finding_id for ra in risk_acceptances],
        )
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
        finding_titles = {}

    # Query string of the current view without paging/sorting, so pagination and
    # sort links keep every filter.
    view_args = {k: v for k, v in request.args.items(multi=False)
                 if k not in ("page", "sort", "dir") and v not in (None, "")}
    view_args["tab"] = active_tab

    return render_template(
        "findings.html",
        findings=findings,
        total_count=total_count,
        filters=filters,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        sort=sort,
        sort_dir=direction,
        view_args=view_args,
        active_tab=active_tab,
        status_options=FINDING_STATUS_FILTERS,
        bulk_statuses=BULK_FINDING_STATUSES,
        can_write=session.get("role") in ("admin", "analyst"),
        asset_labels=asset_labels,
        finding_titles=finding_titles,
        user_names=_tenant_user_names(tenant_id),
        remediations=remediations,
        total_remediations=total_remediations,
        in_progress_count=in_progress_count,
        pending_verification_count=pending_verification_count,
        completed_remediations_count=completed_remediations_count,
        sla_policies=sla_policies,
        sla_snapshots=sla_snapshots,
        on_track_count=sla_counts.get("ON_TRACK", 0),
        warning_count=sla_counts.get("WARNING", 0),
        breached_count=sla_counts.get("BREACHED", 0),
        paused_count=sla_counts.get("PAUSED", 0),
        risk_acceptances=risk_acceptances,
    )


@bp.route("/finding/<finding_id>")
@login_required
def finding_detail(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    observations = repository.get_observations_for_finding(finding_id, tenant_id=tenant_id)
    history = repository.get_finding_history(finding_id, tenant_id=tenant_id)
    comments = repository.get_finding_comments(finding_id, tenant_id=tenant_id)
    remediation = repository.get_remediation_by_finding(finding_id, tenant_id=tenant_id)
    remediation_actions = repository.get_remediation_actions(remediation.id, tenant_id=tenant_id) if remediation else []
    risk_acceptance = repository.get_risk_acceptance_by_finding(finding_id, tenant_id=tenant_id)
    tickets = repository.get_ticket_references_for_finding(finding_id, tenant_id=tenant_id)
    user_names = _tenant_user_names(tenant_id)
    all_ticketing = ticketing.list_ticketing_integrations(repository, tenant_id)

    return render_template(
        "finding_detail.html",
        finding=finding,
        observations=observations,
        history=history,
        comments=comments,
        remediation=remediation,
        remediation_actions=remediation_actions,
        risk_acceptance=risk_acceptance,
        tickets=tickets,
        ticketing_integrations=[i for i in all_ticketing if i.enabled],
        ticket_integrations={i.id: i.name for i in all_ticketing},
        enabled_integration_ids={i.id for i in all_ticketing if i.enabled},
        can_write=session.get("role") in ("admin", "analyst"),
        user_names=user_names,
        false_positive_actor=user_names.get(finding.false_positive_by, finding.false_positive_by or ""),
    )


@bp.route("/finding/<finding_id>/status", methods=["POST"])
@analyst_required
def transition_finding(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    new_status = request.form.get("new_status", "").strip()
    comment = request.form.get("comment", "").strip()
    expected_version_raw = request.form.get("expected_version")
    expected_version = int(expected_version_raw) if expected_version_raw else None

    if not new_status:
        flash("Target status is required.", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id))
    if _is_workflow_only_status(new_status):
        flash("Risk acceptance requires an approved risk-acceptance request.", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 403

    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    try:
        finding = repository.transition_finding_status(
            finding_id=finding_id,
            new_status=new_status,
            actor_user_id=session.get("user_id", "analyst"),
            tenant_id=tenant_id,
            comment=comment,
            expected_version=expected_version,
        )
        flash(f"Finding status updated to {finding.status}.", "success")
        return redirect(url_for("finding_detail", finding_id=finding_id))
    except OptimisticLockError as ole:
        flash(f"Conflict: The finding was modified concurrently ({ole}). Please reload.", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 409
    except InvalidStateTransitionError as iste:
        flash(f"Invalid transition: {iste}", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 409
    except FalsePositiveJustificationError as fpe:
        flash(str(fpe), "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 400
    except Exception as e:
        flash(f"Error: {e}", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id)), 400


@bp.route("/findings/bulk-status", methods=["POST"])
@analyst_required
def bulk_finding_status():
    """Move several findings to IN_PROGRESS or REMEDIATED in one CSRF-protected POST."""
    tenant_id = session.get("tenant_id", "default-tenant")
    back = _safe_findings_return(request.form.get("return_to", ""))
    new_status = (request.form.get("new_status") or "").strip().upper()
    ids = [i.strip() for i in request.form.getlist("finding_ids") if i and i.strip()]
    ids = list(dict.fromkeys(ids))

    if new_status not in BULK_FINDING_STATUSES:
        flash("Bulk actions can only move findings to In Progress or Remediated.", "error")
        return redirect(back), 400
    if not ids:
        flash("Select at least one finding.", "error")
        return redirect(back), 400
    if len(ids) > BULK_FINDING_LIMIT:
        flash(f"Select at most {BULK_FINDING_LIMIT} findings at a time.", "error")
        return redirect(back), 400

    actor = session.get("user_id", "analyst")
    updated, skipped = 0, []
    for fid in ids:
        finding = repository.get_finding(fid, tenant_id=tenant_id)
        if not finding:
            skipped.append(fid)
            continue
        if str(finding.status).upper() == new_status:
            continue
        try:
            repository.transition_finding_status(
                finding_id=fid,
                new_status=new_status,
                actor_user_id=actor,
                tenant_id=tenant_id,
                comment="Bulk status update",
            )
            updated += 1
        except (InvalidStateTransitionError, OptimisticLockError, FalsePositiveJustificationError):
            skipped.append(fid)
        except Exception:
            logging.getLogger(__name__).warning("Bulk status update failed for %s", fid, exc_info=True)
            skipped.append(fid)

    label = humanize(new_status)
    if updated:
        flash(f"{updated} finding(s) moved to {label}.", "success")
    if skipped:
        flash(f"{len(skipped)} finding(s) skipped: not found or the transition to {label} is not allowed "
              "from their current status.", "warning")
    if not updated and not skipped:
        flash(f"The selected findings are already {label}.", "info")
    return redirect(back)


@bp.route("/finding/<finding_id>/comment", methods=["POST"])
@analyst_required
def add_finding_comment_route(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    body = request.form.get("comment", "").strip()
    if body:
        comment = FindingComment(
            tenant_id=tenant_id,
            finding_id=finding_id,
            author_user_id=session.get("user_id", "analyst"),
            author_username=session.get("username", "analyst"),
            body=body,
        )
        repository.add_finding_comment(comment)
        flash("Comment added.", "success")
    return redirect(url_for("finding_detail", finding_id=finding_id))


@bp.route("/finding/<finding_id>/remediation", methods=["POST"])
@analyst_required
def create_remediation_plan(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    owner = request.form.get("owner", "").strip()
    due_date = request.form.get("due_date", "").strip()

    remediation = Remediation(
        tenant_id=tenant_id,
        finding_id=finding_id,
        title=f"Remediate: {finding.title}",
        description=finding.remediation or "Remediation plan",
        owner_user_id=owner,
        priority=finding.priority_band,
        due_date=due_date or None,
        status="OPEN",
    )
    repository.create_remediation(remediation)
    flash("Remediation plan created.", "success")
    return redirect(url_for("finding_detail", finding_id=finding_id))


@bp.route("/finding/<finding_id>/risk-acceptance", methods=["POST"])
@analyst_required
def request_risk_acceptance(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)

    reason = request.form.get("reason", "").strip()
    controls = request.form.get("compensating_controls", "").strip()
    valid_until = request.form.get("valid_until", "").strip()

    if not reason or not valid_until:
        flash("Reason and validity date are required for risk exception.", "error")
        return redirect(url_for("finding_detail", finding_id=finding_id))

    ra = RiskAcceptance(
        tenant_id=tenant_id,
        finding_id=finding_id,
        requested_by=session.get("user_id", "analyst"),
        reason=reason,
        compensating_controls=controls,
        valid_until=valid_until,
        status="PENDING",
    )
    repository.create_risk_acceptance(ra)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        action="risk_acceptance_requested",
        resource_type="risk_acceptance",
        resource_id=ra.id,
        metadata={"finding_id": finding_id, "valid_until": valid_until}
    )
    flash("Risk exception request submitted for administrative review.", "success")
    return redirect(url_for("finding_detail", finding_id=finding_id))


@bp.route("/risk-acceptance/<ra_id>/action", methods=["POST"])
@admin_required
def action_risk_acceptance(ra_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    ra = repository.get_risk_acceptance(ra_id, tenant_id=tenant_id)
    if not ra:
        abort(404)

    action = request.form.get("action", "").lower().strip()
    current_user_id = session.get("user_id", "")

    # Two-Person Rule: self-approval is forbidden
    if action == "approve":
        if ra.requested_by == current_user_id:
            flash("Two-person rule violation: You cannot approve your own risk exception request.", "error")
            return redirect(url_for("finding_detail", finding_id=ra.finding_id)), 400

        ra.status = "APPROVED"
        ra.approved_by = current_user_id
        repository.update_risk_acceptance(ra)

        # Transition finding to RISK_ACCEPTED
        repository.transition_finding_status(
            finding_id=ra.finding_id,
            new_status=FindingStatus.RISK_ACCEPTED.value,
            actor_user_id=current_user_id,
            tenant_id=tenant_id,
            comment=f"Risk acceptance approved until {ra.valid_until}. Reason: {ra.reason}"
        )
        flash("Risk exception approved. SLA paused.", "success")

    elif action == "reject":
        ra.status = "REJECTED"
        ra.approved_by = current_user_id
        repository.update_risk_acceptance(ra)
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=current_user_id,
            action="risk_acceptance_rejected",
            resource_type="risk_acceptance",
            resource_id=ra.id,
        )
        flash("Risk exception request rejected.", "success")

    elif action == "revoke":
        ra.status = "REVOKED"
        repository.update_risk_acceptance(ra)
        repository.transition_finding_status(
            finding_id=ra.finding_id,
            new_status=FindingStatus.REOPENED.value,
            actor_user_id=current_user_id,
            tenant_id=tenant_id,
            comment=f"Risk acceptance revoked by admin {session.get('username', '')}"
        )
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=current_user_id,
            action="risk_acceptance_revoked",
            resource_type="risk_acceptance",
            resource_id=ra.id,
        )
        flash("Risk exception revoked. Finding reopened.", "info")

    return redirect(url_for("finding_detail", finding_id=ra.finding_id))


@bp.route("/finding/<finding_id>/ticket", methods=["POST"])
@analyst_required
def create_ticket_route(finding_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not finding:
        abort(404)
    back = redirect(url_for("finding_detail", finding_id=finding_id))

    available = ticketing.list_ticketing_integrations(repository, tenant_id, enabled_only=True)
    integration_id = (request.form.get("integration_id") or "").strip()
    if integration_id:
        integ = next((i for i in available if i.id == integration_id), None)
        if integ is None:
            abort(404)
    else:
        # Legacy form field: pick the first enabled integration of that type.
        itype = (request.form.get("integration_type") or "").strip().lower()
        integ = next((i for i in available if not itype or i.type == itype), None)
    if integ is None:
        flash("No Jira or ServiceNow integration is enabled. An administrator can add one in "
              "Settings → Integrations.", "error")
        return back, 400

    existing = ticketing.open_ticket_for(repository, integ, finding)
    if existing:
        flash(f"Ticket {existing.external_ticket_id} is already open for this finding.", "info")
        return back

    try:
        ref = ticketing.create_ticket(repository, integ, finding)
    except IntegrationError as exc:
        _audit_ticketing(tenant_id, "ticket_create_failed", "finding", finding.id, result="failure",
                         integration_id=integ.id, integration_type=integ.type, error=str(exc))
        flash(f"Could not create the {integ.name} ticket: {exc}", "error")
        return back

    _audit_ticketing(tenant_id, "ticket_created", "finding", finding.id, integration_id=integ.id,
                     integration_type=integ.type, external_ticket_id=ref.external_ticket_id)
    flash(f"Ticket {ref.external_ticket_id} created in {integ.name}.", "success")
    return back


@bp.route("/finding/<finding_id>/ticket/<ticket_id>/sync", methods=["POST"])
@analyst_required
def sync_ticket_route(finding_id, ticket_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    finding = repository.get_finding(finding_id, tenant_id=tenant_id)
    ref = repository.get_ticket_reference(ticket_id, tenant_id=tenant_id)
    if not finding or not ref or ref.finding_id != finding.id:
        abort(404)
    back = redirect(url_for("finding_detail", finding_id=finding_id))
    integ = repository.get_integration(ref.integration_id, tenant_id=tenant_id)
    if not integ or not integ.enabled:
        flash("The integration for this ticket is missing or disabled.", "error")
        return back, 400
    try:
        outcome = ticketing.sync_ticket(repository, ref, integ, finding)
    except IntegrationError as exc:
        flash(f"Could not refresh {ref.external_ticket_id}: {exc}", "error")
        return back
    if outcome["closed"]:
        _audit_ticketing(tenant_id, "ticket_closed", "finding", finding.id, integration_id=integ.id,
                         external_ticket_id=ref.external_ticket_id)
        flash(f"{ref.external_ticket_id} was closed because the finding is resolved.", "success")
    else:
        flash(f"{ref.external_ticket_id} is {ref.status.replace('_', ' ')}.", "success")
    return back


@bp.route("/remediation")
@login_required
def remediation_dashboard():
    return redirect(url_for("findings_list", tab="remediation"))


@bp.route("/sla")
@login_required
def sla_dashboard():
    return redirect(url_for("findings_list", tab="sla"))


@bp.route("/risk-acceptances")
@login_required
def risk_acceptance_list():
    return redirect(url_for("findings_list", tab="exceptions"))
