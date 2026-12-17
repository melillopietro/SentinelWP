"""REST API v1 (/api/v1/*): API-key or session authenticated, tenant scoped.

/api/v1/scans (POST) stays in app.py for now: tests patch the scan dispatch
hooks on the app module.
"""
import logging
from datetime import datetime, timedelta, timezone
from flask import request, url_for, jsonify, g
from core import repository
from core.finding_query import normalize_sort, parse_page_args
from core.models import Remediation, RiskAcceptance
from core.authorization import is_platform_admin
from core.lifecycle import (
    FindingStatus,
    InvalidStateTransitionError,
    OptimisticLockError,
    FalsePositiveJustificationError,
)
from core.api_auth import require_scope, generate_api_key, caller_can_write
from core.integrations.webhook import deliver_webhook_payload
from core.csrf import csrf
from routes.common import (
    _business_unit_code_taken,
    _is_workflow_only_status,
    _serialize_scan_for_api,
)
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("api_v1", __name__)


@bp.route("/api/v1/scans/<scan_id>", methods=["GET"])
@csrf.exempt
@require_scope("findings:read")
def api_v1_get_scan(scan_id):
    """Return scan status and findings (including usernames in enumeration raw_data)."""
    tenant_id = g.tenant_id
    scan = repository.get_scan(scan_id, tenant_id=tenant_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    findings = repository.get_findings_for_scan(scan_id, tenant_id=tenant_id)
    job = repository.get_scan_job_by_scan_id(scan_id, tenant_id=tenant_id)
    payload = _serialize_scan_for_api(scan, findings)
    if job:
        payload["job"] = {
            "id": job.id,
            "status": job.status,
            "progress": job.progress_percent,
            "current_step": job.current_step,
            "error_code": job.error_code,
            "error_message": job.error_message,
        }
    return jsonify(payload)


@bp.route("/api/v1/finding-titles", methods=["GET"])
@csrf.exempt
@require_scope("findings:read")
def api_v1_finding_titles():
    """
    Catalog of finding title templates for translation tooling.
    Query: include_db=true to merge titles observed in this tenant's DB.
    """
    from core.finding_catalog import load_finding_title_catalog
    include_db = request.args.get("include_db", "false").lower() in ("1", "true", "yes")
    catalog = load_finding_title_catalog(include_db=include_db, tenant_id=g.tenant_id)
    return jsonify(catalog)


@bp.route("/api/v1/assets", methods=["GET"])
@csrf.exempt
@require_scope("assets:read", "findings:read")
def api_v1_assets():
    tenant_id = g.tenant_id
    assets = repository.list_assets(tenant_id)
    return jsonify({
        "total": len(assets),
        "assets": [{
            "id": a.id,
            "canonical_url": a.canonical_url,
            "hostname": a.hostname,
            "display_name": a.display_name,
            "environment": a.environment,
            "criticality": a.criticality,
            "internet_exposure": a.internet_exposure,
            "authorization_status": a.authorization_status,
            "last_scan_at": getattr(a, "last_scan_at", None),
            "created_at": a.created_at,
        } for a in assets]
    })


@bp.route("/api/v1/findings", methods=["GET"])
@csrf.exempt
@require_scope("findings:read")
def api_v1_findings():
    tenant_id = g.tenant_id
    filters = {
        "status": request.args.get("status"),
        "severity": request.args.get("severity"),
        "priority_band": request.args.get("priority_band"),
        "sla_status": request.args.get("sla_status"),
        "asset_id": request.args.get("asset_id"),
        "search": request.args.get("search"),
        "kev": True if request.args.get("kev") == "true" else None,
    }
    page, page_size = parse_page_args(request.args)
    sort, direction = normalize_sort(request.args.get("sort"), request.args.get("dir"))

    findings, total_count = repository.list_findings(
        tenant_id, filters=filters, page=page, page_size=page_size, sort=sort, direction=direction
    )
    return jsonify({
        "total": total_count,
        "page": page,
        "page_size": page_size,
        "findings": [{
            "id": f.id,
            "title": f.title,
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "priority_score": f.priority_score,
            "priority_band": f.priority_band,
            "status": f.status,
            "sla_status": f.sla_status,
            "sla_due_at": f.sla_due_at,
            "kev": f.kev,
            "cve_id": f.cve_id,
            "fingerprint": f.fingerprint,
            "version": f.version,
            "asset_id": f.asset_id,
            "created_at": f.created_at,
            "updated_at": f.updated_at,
        } for f in findings]
    })


@bp.route("/api/v1/findings/<finding_id>", methods=["GET"])
@csrf.exempt
@require_scope("findings:read")
def api_v1_finding_detail(finding_id):
    tenant_id = g.tenant_id
    f = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not f:
        return jsonify({"error": "Finding not found"}), 404

    observations = repository.get_observations_for_finding(finding_id, tenant_id=tenant_id)
    history = repository.get_finding_history(finding_id, tenant_id=tenant_id)

    return jsonify({
        "id": f.id,
        "tenant_id": f.tenant_id,
        "asset_id": f.asset_id,
        "scan_id": f.scan_id,
        "title": f.title,
        "description": f.description,
        "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
        "priority_score": f.priority_score,
        "priority_band": f.priority_band,
        "status": f.status,
        "version": f.version,
        "fingerprint": f.fingerprint,
        "sla_status": f.sla_status,
        "sla_due_at": f.sla_due_at,
        "kev": f.kev,
        "cve_id": f.cve_id,
        "observation_count": f.observation_count,
        "observations": [{"scan_id": o.scan_id, "observed_at": o.observed_at} for o in observations],
        "history": [{"action": h.action, "old_status": h.old_status, "new_status": h.new_status, "created_at": h.created_at} for h in history],
        "created_at": f.created_at,
        "updated_at": f.updated_at,
    })


@bp.route("/api/v1/findings/<finding_id>/status", methods=["POST"])
@csrf.exempt
@require_scope("findings:write")
def api_v1_finding_status(finding_id):
    tenant_id = g.tenant_id
    f = repository.get_finding(finding_id, tenant_id=tenant_id)
    if not f:
        return jsonify({"error": "Finding not found"}), 404

    data = request.get_json() or {}
    new_status = data.get("status")
    comment = data.get("comment") or ""
    if not isinstance(comment, str):
        return jsonify({"error": "comment must be a string"}), 400
    expected_version = data.get("expected_version")

    if not new_status:
        return jsonify({"error": "status field is required"}), 400
    if _is_workflow_only_status(new_status):
        return jsonify({
            "error": "Forbidden",
            "detail": "RISK_ACCEPTED is set only by approving a risk acceptance (/api/v1/risk-acceptances)",
        }), 403

    try:
        updated = repository.transition_finding_status(
            finding_id=finding_id,
            new_status=new_status,
            actor_user_id=g.user_id,
            tenant_id=tenant_id,
            comment=comment,
            expected_version=expected_version,
        )
        return jsonify({
            "message": "Status updated successfully",
            "finding_id": updated.id,
            "status": updated.status,
            "version": updated.version,
        })
    except OptimisticLockError as ole:
        return jsonify({"error": "Conflict", "detail": str(ole)}), 409
    except InvalidStateTransitionError as iste:
        return jsonify({"error": "Conflict", "detail": str(iste)}), 409
    except FalsePositiveJustificationError as fpe:
        return jsonify({"error": "Justification required", "detail": str(fpe)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/v1/remediations", methods=["GET", "POST"])
@csrf.exempt
def api_v1_remediations():
    if request.method == "GET":
        @require_scope("findings:read")
        def _get():
            tenant_id = g.tenant_id
            status = request.args.get("status")
            rems = repository.list_remediations(tenant_id, status=status)
            return jsonify([{
                "id": r.id,
                "finding_id": r.finding_id,
                "title": r.title,
                "status": r.status,
                "priority": r.priority,
                "owner": r.owner_user_id or r.owner_external,
                "due_date": r.due_date,
                "verification_status": r.verification_status,
            } for r in rems])
        return _get()
    else:
        @require_scope("remediation:write")
        def _post():
            tenant_id = g.tenant_id
            data = request.get_json() or {}
            finding_id = data.get("finding_id")
            if not finding_id:
                return jsonify({"error": "finding_id is required"}), 400
            f = repository.get_finding(finding_id, tenant_id=tenant_id)
            if not f:
                return jsonify({"error": "Finding not found"}), 404

            rem = Remediation(
                tenant_id=tenant_id,
                finding_id=finding_id,
                title=data.get("title", f"Remediate {f.title}"),
                description=data.get("description", f.remediation),
                owner_user_id=data.get("owner"),
                priority=data.get("priority", f.priority_band),
                due_date=data.get("due_date"),
                status="OPEN",
            )
            created = repository.create_remediation(rem)
            return jsonify({"message": "Remediation plan created", "remediation_id": created.id}), 201
        return _post()


@bp.route("/api/v1/risk-acceptances", methods=["GET", "POST"])
@csrf.exempt
def api_v1_risk_acceptances():
    if request.method == "GET":
        @require_scope("findings:read")
        def _get():
            tenant_id = g.tenant_id
            status = request.args.get("status")
            ras = repository.list_risk_acceptances(tenant_id, status=status)
            return jsonify([{
                "id": ra.id,
                "finding_id": ra.finding_id,
                "requested_by": ra.requested_by,
                "approved_by": ra.approved_by,
                "status": ra.status,
                "valid_until": ra.valid_until,
                "reason": ra.reason,
            } for ra in ras])
        return _get()
    else:
        @require_scope("findings:write")
        def _post():
            tenant_id = g.tenant_id
            data = request.get_json() or {}
            finding_id = data.get("finding_id")
            reason = data.get("reason")
            valid_until = data.get("valid_until")

            if not finding_id or not reason or not valid_until:
                return jsonify({"error": "finding_id, reason, and valid_until are required"}), 400

            f = repository.get_finding(finding_id, tenant_id=tenant_id)
            if not f:
                return jsonify({"error": "Finding not found"}), 404

            ra = RiskAcceptance(
                tenant_id=tenant_id,
                finding_id=finding_id,
                requested_by=g.user_id,
                reason=reason,
                business_justification=data.get("business_justification", ""),
                compensating_controls=data.get("compensating_controls", ""),
                valid_until=valid_until,
                status="PENDING",
            )
            created = repository.create_risk_acceptance(ra)
            return jsonify({"message": "Risk acceptance request submitted", "id": created.id}), 201
        return _post()


@bp.route("/api/v1/risk-acceptances/<ra_id>/approve", methods=["POST"])
@csrf.exempt
@require_scope("admin")
def api_v1_approve_risk_acceptance(ra_id):
    tenant_id = g.tenant_id
    ra = repository.get_risk_acceptance(ra_id, tenant_id=tenant_id)
    if not ra:
        return jsonify({"error": "Risk acceptance not found"}), 404

    # Two-Person Rule: Approver cannot be requester
    if ra.requested_by == g.user_id:
        return jsonify({"error": "Forbidden", "detail": "Two-person rule violation: You cannot approve your own exception request"}), 403

    ra.status = "APPROVED"
    ra.approved_by = g.user_id
    repository.update_risk_acceptance(ra)

    # Pause SLA on finding
    repository.transition_finding_status(
        finding_id=ra.finding_id,
        new_status=FindingStatus.RISK_ACCEPTED.value,
        actor_user_id=g.user_id,
        tenant_id=tenant_id,
        comment=f"Risk acceptance approved until {ra.valid_until}"
    )

    return jsonify({"message": "Risk acceptance approved", "status": "APPROVED"})


@bp.route("/api/v1/risk-acceptances/<ra_id>/reject", methods=["POST"])
@csrf.exempt
@require_scope("admin")
def api_v1_reject_risk_acceptance(ra_id):
    tenant_id = g.tenant_id
    ra = repository.get_risk_acceptance(ra_id, tenant_id=tenant_id)
    if not ra:
        return jsonify({"error": "Risk acceptance not found"}), 404

    ra.status = "REJECTED"
    ra.approved_by = g.user_id
    repository.update_risk_acceptance(ra)

    return jsonify({"message": "Risk acceptance rejected", "status": "REJECTED"})


@bp.route("/api/v1/risk-acceptances/<ra_id>/revoke", methods=["POST"])
@csrf.exempt
@require_scope("admin")
def api_v1_revoke_risk_acceptance(ra_id):
    tenant_id = g.tenant_id
    ra = repository.get_risk_acceptance(ra_id, tenant_id=tenant_id)
    if not ra:
        return jsonify({"error": "Risk acceptance not found"}), 404

    ra.status = "REVOKED"
    repository.update_risk_acceptance(ra)
    repository.transition_finding_status(
        finding_id=ra.finding_id,
        new_status=FindingStatus.REOPENED.value,
        actor_user_id=g.user_id,
        tenant_id=tenant_id,
        comment="Risk acceptance revoked"
    )
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=g.user_id,
        action="risk_acceptance_revoked",
        resource_type="risk_acceptance",
        resource_id=ra.id,
    )
    return jsonify({"message": "Risk acceptance revoked", "status": "REVOKED"})


@bp.route("/api/v1/api-keys", methods=["GET", "POST"])
@csrf.exempt
@require_scope("admin")
def api_v1_api_keys():
    tenant_id = g.tenant_id
    if request.method == "GET":
        keys = repository.list_api_keys(tenant_id)
        return jsonify([{
            "id": k.id,
            "name": k.name,
            "scopes": k.scopes,
            "created_at": k.created_at,
            "last_used_at": k.last_used_at,
            "expires_at": k.expires_at,
            "revoked": bool(k.revoked_at),
        } for k in keys])
    else:
        data = request.get_json() or {}
        name = data.get("name", "Default API Key")
        scopes = data.get("scopes", ["findings:read"])
        expires_at = data.get("expires_at")

        api_key, raw_token = generate_api_key(name=name, tenant_id=tenant_id, scopes=scopes, expires_at=expires_at)
        repository.create_api_key(api_key)

        return jsonify({
            "id": api_key.id,
            "name": api_key.name,
            "scopes": api_key.scopes,
            "token": raw_token,
            "note": "Save this token now; it will not be displayed again.",
            "created_at": api_key.created_at,
        }), 201


@bp.route("/api/v1/api-keys/<key_id>", methods=["DELETE"])
@csrf.exempt
@require_scope("admin")
def api_v1_revoke_api_key(key_id):
    tenant_id = g.tenant_id
    revoked = repository.revoke_api_key(key_id, tenant_id=tenant_id)
    if not revoked:
        return jsonify({"error": "API Key not found"}), 404
    return jsonify({"message": "API key revoked successfully"})


@bp.route("/api/v1/api-keys/rotate", methods=["POST"])
@bp.route("/api/v1/auth/rotate-key", methods=["POST"])
@csrf.exempt
@require_scope("admin")
def api_v1_rotate_api_key():
    """
    Zero-downtime API key rotation.
    Rotates the active key for the tenant (or specified key_id) with an optional grace period.
    """
    tenant_id = g.tenant_id
    data = request.get_json(silent=True) or {}
    key_id = data.get("key_id") or getattr(g, "api_key_id", None)
    grace_period_hours = int(data.get("grace_period_hours", 24))

    target_key = None
    if key_id:
        target_key = repository.get_api_key(key_id, tenant_id=tenant_id)
    if not target_key:
        all_keys = repository.list_api_keys(tenant_id)
        target_key = next((k for k in all_keys if not k.revoked_at), None)

    if not target_key:
        return jsonify({"error": "No active API key found to rotate"}), 404

    from core.api_auth import generate_api_key
    new_api_key, raw_token = generate_api_key(
        name=f"{target_key.name} (Rotated)",
        tenant_id=tenant_id,
        scopes=target_key.scopes,
        expires_at=target_key.expires_at,
    )
    repository.create_api_key(new_api_key)

    if grace_period_hours <= 0:
        repository.revoke_api_key(target_key.id, tenant_id=tenant_id)
        retired_status = "revoked_immediately"
    else:
        grace_expiry = (datetime.now(timezone.utc) + timedelta(hours=grace_period_hours)).isoformat()
        target_key.expires_at = grace_expiry
        repository.update_api_key(target_key)
        retired_status = f"active_until_{grace_expiry}"

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=getattr(g, "user_id", "api"),
        actor_username=f"api_key:{target_key.key_prefix or target_key.id[:8]}",
        action="api_key_rotated",
        resource_type="api_key",
        resource_id=new_api_key.id,
        metadata={
            "old_key_id": target_key.id,
            "grace_period_hours": grace_period_hours,
            "status": retired_status,
        },
    )

    return jsonify({
        "status": "success",
        "new_key_id": new_api_key.id,
        "token": raw_token,
        "key_prefix": new_api_key.key_prefix,
        "old_key_status": retired_status,
        "note": "Save the new token now; it will not be displayed again.",
    }), 201


@bp.route("/api/v1/tenants/<tenant_id>", methods=["DELETE"])
@csrf.exempt
@require_scope("admin")
def api_v1_delete_tenant(tenant_id):
    from core.tenant_lifecycle import soft_delete_tenant, hard_delete_tenant
    # Cross-tenant operation: only the platform tenant may call it. A session
    # caller must also hold the admin role (require_scope only blocks viewers).
    caller_role = "admin" if getattr(g, "auth_mode", "") == "api_key" else getattr(g, "role", None)
    if not is_platform_admin(caller_role, getattr(g, "tenant_id", None)):
        return jsonify({"error": "Forbidden", "detail": "Platform administrator required"}), 403
    hard = request.args.get("hard", "false").lower() == "true"
    confirmation = request.headers.get("X-Confirmation", "") or (request.json.get("confirmation", "") if (request.is_json and request.json) else "")
    reason = (request.json.get("reason", "") if (request.is_json and request.json) else "") or "API request"
    actor_id = getattr(g, "user_id", "api_admin")
    try:
        if hard:
            result = hard_delete_tenant(tenant_id, actor_id=actor_id, confirmation=confirmation)
        else:
            result = soft_delete_tenant(tenant_id, actor_id=actor_id, reason=reason)
        return jsonify({"status": "success", "result": result}), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        logger.error(f"Tenant deletion error: {e}")
        return jsonify({"error": "Internal error"}), 500


@bp.route("/api/v1/webhooks/deliver", methods=["POST"])
@csrf.exempt
@require_scope("admin")
def api_v1_trigger_webhook():
    tenant_id = g.tenant_id
    data = request.get_json() or {}
    event = data.get("event", "test.event")
    payload = data.get("payload", {"test": True})
    integration_id = data.get("integration_id")

    if not integration_id:
        integrations = repository.list_integrations(tenant_id, type="webhook")
        if not integrations:
            return jsonify({"error": "No webhook integrations configured for this tenant"}), 404
        integ = integrations[0]
    else:
        integ = repository.get_integration(integration_id, tenant_id=tenant_id)
        if not integ:
            return jsonify({"error": "Integration not found"}), 404

    delivery = deliver_webhook_payload(integ, event, payload)
    repository.create_webhook_delivery(delivery)

    return jsonify({
        "delivery_id": delivery.id,
        "event": delivery.event,
        "status": delivery.status,
        "attempt": delivery.attempt,
        "last_error": delivery.last_error,
    })


@bp.route("/api/v1/portfolio", methods=["GET"])
@require_scope("viewer")
def api_v1_portfolio():
    tenant_id = g.tenant_id
    bu_id = request.args.get("business_unit_id")
    metrics = repository.get_portfolio_metrics(tenant_id, bu_id=bu_id)
    return jsonify({"data": metrics, "meta": {"tenant_id": tenant_id, "business_unit_id": bu_id}})


@bp.route("/api/v1/discovery/scopes", methods=["GET", "POST"])
@csrf.exempt
@require_scope("viewer")
def api_v1_discovery_scopes():
    tenant_id = g.tenant_id
    if request.method == "POST":
        if not caller_can_write("assets:write"):
            return jsonify({"error": "Forbidden", "detail": "Analyst or admin role required"}), 403
        data = request.get_json() or {}
        if not data.get("name") or not data.get("root_domain"):
            return jsonify({"error": "name and root_domain are required"}), 400
        from core.models import DiscoveryScope
        scope = DiscoveryScope(
            tenant_id=tenant_id,
            name=data["name"],
            root_domain=data["root_domain"].strip().lower(),
            allowed_suffixes=data.get("allowed_suffixes", []),
            excluded_patterns=data.get("excluded_patterns", []),
            max_depth=int(data.get("max_depth", 2)),
            enabled=bool(data.get("enabled", True)),
            created_by=getattr(g, "user_id", "api_user")
        )
        repository.save_discovery_scope(scope)
        return jsonify({"data": scope.__dict__, "meta": {"status": "created"}}), 201

    scopes = repository.list_discovery_scopes(tenant_id)
    return jsonify({"data": [s.__dict__ for s in scopes], "meta": {"count": len(scopes)}})


@bp.route("/api/v1/discovery/candidates", methods=["GET"])
@require_scope("viewer")
def api_v1_discovery_candidates():
    tenant_id = g.tenant_id
    status = request.args.get("status")
    scope_id = request.args.get("scope_id")
    candidates = repository.list_discovered_assets(tenant_id, status=status, scope_id=scope_id)
    return jsonify({"data": [c.__dict__ for c in candidates], "meta": {"count": len(candidates)}})


@bp.route("/api/v1/discovery/candidates/<candidate_id>/promote", methods=["POST"])
@csrf.exempt
@require_scope("analyst")
def api_v1_promote_candidate(candidate_id):
    tenant_id = g.tenant_id
    data = request.get_json() or {}
    from core.easm.discovery import BoundedDiscoveryEngine
    engine = BoundedDiscoveryEngine(tenant_id)
    try:
        asset = engine.promote_candidate_to_asset(
            candidate_id=candidate_id,
            actor_user_id=getattr(g, "user_id", "api_user"),
            business_unit_id=data.get("business_unit_id"),
            criticality=data.get("criticality", "medium")
        )
        return jsonify({"data": asset.__dict__, "meta": {"promoted": True}}), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/api/v1/evidence/<evidence_id>", methods=["GET"])
@require_scope("viewer")
def api_v1_get_evidence(evidence_id):
    tenant_id = g.tenant_id
    from core.evidence.store import EvidenceStore
    store = EvidenceStore(tenant_id)
    ev = store.get_sanitized_evidence(evidence_id, actor_role=getattr(g, "role", "viewer"))
    if not ev:
        return jsonify({"error": "Evidence not found"}), 404
    resp_data = ev.__dict__.copy()
    return jsonify({"data": resp_data, "meta": {"sanitized": True, "immutable": True}})


@bp.route("/api/v1/business-units", methods=["GET", "POST"])
@csrf.exempt
@require_scope("viewer")
def api_v1_business_units():
    tenant_id = g.tenant_id
    if request.method == "POST":
        if not caller_can_write("assets:write"):
            return jsonify({"error": "Forbidden", "detail": "Analyst or admin role required"}), 403
        data = request.get_json() or {}
        if not data.get("name") or not data.get("code"):
            return jsonify({"error": "name and code are required"}), 400
        if _business_unit_code_taken(tenant_id, data["code"].strip().upper()):
            return jsonify({"error": "A business unit with this code already exists"}), 409
        from core.models import BusinessUnit
        bu = BusinessUnit(
            tenant_id=tenant_id,
            name=data["name"],
            code=data["code"].strip().upper(),
            parent_id=data.get("parent_id"),
            owner_user_id=data.get("owner_user_id"),
            criticality=data.get("criticality", "medium")
        )
        repository.save_business_unit(bu)
        return jsonify({"data": bu.__dict__, "meta": {"status": "created"}}), 201

    bus = repository.list_business_units(tenant_id)
    return jsonify({"data": [b.__dict__ for b in bus], "meta": {"count": len(bus)}})


@bp.route("/api/v1/technologies", methods=["GET"])
@require_scope("viewer")
def api_v1_technologies():
    tenant_id = g.tenant_id
    asset_id = request.args.get("asset_id")
    obs = repository.list_technology_observations(tenant_id, asset_id=asset_id)
    return jsonify({"data": [o.__dict__ for o in obs], "meta": {"count": len(obs)}})


@bp.route("/api/v1/data-quality", methods=["GET"])
@require_scope("viewer")
def api_v1_data_quality():
    tenant_id = g.tenant_id
    unresolved_only = request.args.get("unresolved", "true").lower() == "true"
    issues = repository.list_data_quality_issues(tenant_id, unresolved_only=unresolved_only)
    return jsonify({"data": [i.__dict__ for i in issues], "meta": {"count": len(issues)}})


@bp.route("/api/v1/saved-views", methods=["GET", "POST"])
@csrf.exempt
@require_scope("viewer")
def api_v1_saved_views():
    tenant_id = g.tenant_id
    user_id = getattr(g, "user_id", "")
    if request.method == "POST":
        data = request.get_json() or {}
        if not data.get("name") or not data.get("filters"):
            return jsonify({"error": "name and filters are required"}), 400
        from core.models import SavedView
        view = SavedView(
            tenant_id=tenant_id,
            user_id=user_id,
            name=data["name"],
            resource_type=data.get("resource_type", "portfolio"),
            filters_json=data.get("filters", {}),
            is_shared=bool(data.get("is_shared", False))
        )
        repository.save_saved_view(view)
        return jsonify({"data": view.__dict__, "meta": {"status": "created"}}), 201

    views = repository.list_saved_views(tenant_id, user_id=user_id)
    return jsonify({"data": [v.__dict__ for v in views], "meta": {"count": len(views)}})


@bp.route("/api/v1/search", methods=["GET"])
@require_scope("assets:read", "findings:read")
def api_v1_global_search():
    """Tenant-scoped quick search across assets, findings and business units.

    Used by the Cmd/Ctrl+K palette. Returns only display fields and the URL of
    each result, never whole records.
    """
    tenant_id = g.tenant_id
    query = (request.args.get("q") or "").strip()[:100]
    empty = {"data": {"assets": [], "findings": [], "business_units": []}, "meta": {"total": 0, "query": query}}
    if len(query) < 2:
        return jsonify(empty)
    q_lower = query.lower()
    limit = min(20, max(1, request.args.get("limit", 8, type=int) or 8))

    assets = repository.list_assets(tenant_id, filters={"query": query}, limit=limit)
    findings, _ = repository.list_findings(tenant_id, filters={"search": query}, page=1, page_size=limit)
    bus = [b for b in repository.list_business_units(tenant_id)
           if q_lower in (b.name or "").lower() or q_lower in (b.code or "").lower()][:limit]
    asset_labels = repository.get_asset_labels(tenant_id, [f.asset_id for f in findings])

    data = {
        "assets": [{
            "id": a.id,
            "title": a.display_name or a.hostname or a.canonical_url,
            "subtitle": a.canonical_url,
            "url": url_for("asset_detail", asset_id=a.id),
        } for a in assets],
        "findings": [{
            "id": f.id,
            "title": f.title,
            "subtitle": " · ".join(x for x in (
                str(getattr(f.severity, "value", f.severity)).upper(),
                f.cve_id or "",
                asset_labels.get(f.asset_id, ""),
            ) if x),
            "severity": str(getattr(f.severity, "value", f.severity)),
            "url": url_for("finding_detail", finding_id=f.id),
        } for f in findings],
        "business_units": [{
            "id": b.id,
            "title": b.name,
            "subtitle": b.code or "",
            "url": url_for("business_unit_dashboard", bu_id=b.id),
        } for b in bus],
    }
    total = sum(len(v) for v in data.values())
    return jsonify({"data": data, "meta": {"total": total, "query": query}})


@bp.route("/api/v1/monitoring/dashboard", methods=["GET"])
@csrf.exempt
@require_scope("assets:read")
def api_v1_monitoring_dashboard():
    """
    S3-GAP-003: Monitoring dashboard summary endpoint.

    Returns the complete monitoring visibility snapshot for the authenticated
    tenant: asset counts, finding severity summary, scan health, intel freshness
    and 7-day risk trend.

    No sensitive evidence, credential data or cross-tenant information is included.
    Response is tenant-scoped via g.tenant_id set by require_scope().

    RBAC: viewer and above (assets:read scope).
    """
    tenant_id = g.tenant_id
    dashboard = repository.get_monitoring_dashboard(tenant_id)
    return jsonify({"data": dashboard, "meta": {"tenant_id": tenant_id}})


@bp.route("/api/v1/monitoring/assets", methods=["GET"])
@csrf.exempt
@require_scope("assets:read")
def api_v1_monitoring_assets():
    """
    Asset monitoring status endpoint.

    Returns the monitoring state of each asset: enabled/paused, last scan status,
    consecutive failures, WordPress version, and risk score.

    Pagination: ?page=1&page_size=50 (default 50, max 200).
    Filtering: ?monitoring_enabled=true|false, ?status=completed|failed|never
    """
    tenant_id = g.tenant_id
    page, page_size = parse_page_args(request.args, default_page_size=50, max_page_size=200)

    filters: dict = {"tenant_id": tenant_id}
    if request.args.get("monitoring_enabled") in ("true", "1"):
        filters["monitoring_enabled"] = True
    elif request.args.get("monitoring_enabled") in ("false", "0"):
        filters["monitoring_enabled"] = False
    if request.args.get("status"):
        filters["last_scan_status"] = request.args.get("status")

    all_assets = repository.list_assets(tenant_id, filters=filters)
    total = len(all_assets)
    start = (page - 1) * page_size
    page_assets = all_assets[start: start + page_size]

    return jsonify({
        "data": [{
            "id": a.id,
            "canonical_url": a.canonical_url,
            "display_name": a.display_name,
            "environment": a.environment,
            "monitoring_enabled": getattr(a, "monitoring_enabled", False),
            "monitoring_paused_at": getattr(a, "monitoring_paused_at", None),
            "last_scan_id": getattr(a, "last_scan_id", None),
            "last_scan_at": getattr(a, "last_scan_at", None),
            "last_scan_status": getattr(a, "last_scan_status", None),
            "last_successful_scan_at": getattr(a, "last_successful_scan_at", None),
            "consecutive_scan_failures": getattr(a, "consecutive_scan_failures", 0),
            "wp_version": getattr(a, "wp_version", None),
            "risk_score": getattr(a, "risk_score", None),
        } for a in page_assets],
        "meta": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": max(1, (total + page_size - 1) // page_size),
        }
    })


@bp.route("/api/v1/assets/<asset_id>/differential", methods=["GET"])
@csrf.exempt
@require_scope("assets:read", "findings:read")
def api_v1_asset_differential(asset_id):
    """
    S3-GAP-004: Recent security posture changes for an asset.

    Computes or retrieves the differential between the two most recent completed
    scans on the asset. Returns structured NEW/PERSISTING/RESOLVED/REOPENED/UNKNOWN
    change records.

    Object-level authorization: the asset must belong to the authenticated tenant.
    Returns 404 if the asset doesn't exist or belongs to a different tenant.
    Returns 200 with is_complete=false if the new scan was not COMPLETED.
    Returns 200 with an empty changes list if fewer than two completed scans exist.
    """
    tenant_id = g.tenant_id

    # Object-level authorization: verify asset belongs to this tenant
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        return jsonify({"error": "Not found", "detail": "Asset not found or access denied"}), 404

    from core.differential import get_latest_differential_for_asset
    diff = get_latest_differential_for_asset(asset_id=asset_id, tenant_id=tenant_id)
    if diff is None:
        return jsonify({
            "data": {
                "asset_id": asset_id,
                "is_complete": False,
                "incomplete_reason": "Fewer than two completed scans exist for this asset",
                "changes": [],
                "new_count": 0, "persisting_count": 0,
                "resolved_count": 0, "reopened_count": 0,
            },
            "meta": {"tenant_id": tenant_id}
        })

    return jsonify({
        "data": {
            "asset_id": asset_id,
            "baseline_scan_id": diff.baseline_scan_id,
            "new_scan_id": diff.new_scan_id,
            "is_complete": diff.is_complete,
            "incomplete_reason": diff.incomplete_reason,
            "wp_version_changed": diff.wp_version_changed,
            "wp_version_baseline": diff.wp_version_baseline,
            "wp_version_new": diff.wp_version_new,
            "new_count": diff.new_count,
            "persisting_count": diff.persisting_count,
            "resolved_count": diff.resolved_count,
            "reopened_count": diff.reopened_count,
            "changes": [{
                "fingerprint": c.fingerprint,
                "change_state": c.change_state,
                "finding_id": c.finding_id,
                "title": c.title,
                "category": c.category,
                "severity": c.severity,
                "baseline_status": c.baseline_status,
                "new_status": c.new_status,
                "baseline_version": c.baseline_version,
                "new_version": c.new_version,
            } for c in diff.changes],
        },
        "meta": {"tenant_id": tenant_id}
    })


@bp.route("/api/v1/assets/<asset_id>/lifecycle", methods=["GET"])
@csrf.exempt
@require_scope("assets:read", "findings:read")
def api_v1_asset_lifecycle(asset_id):
    """
    Asset finding lifecycle: returns all findings for an asset with their full
    lifecycle history (observations, workflow transitions, comments, remediations).

    Object-level authorization: asset must belong to the authenticated tenant.
    Pagination: ?page=1&page_size=25 (default 25, max 100).
    Filter by status: ?status=OPEN|RESOLVED|REOPENED|etc.
    """
    tenant_id = g.tenant_id

    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        return jsonify({"error": "Not found", "detail": "Asset not found or access denied"}), 404

    page, page_size = parse_page_args(request.args, default_page_size=25, max_page_size=100)
    status_filter = request.args.get("status")

    filters = {"asset_id": asset_id, "tenant_id": tenant_id}
    if status_filter:
        filters["status"] = status_filter

    findings, total_count = repository.list_findings(tenant_id, filters=filters, page=page, page_size=page_size)

    return jsonify({
        "data": [{
            "id": f.id,
            "title": f.title,
            "category": f.category,
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "status": f.status,
            "fingerprint": f.fingerprint,
            "cve_id": f.cve_id,
            "first_seen_at": f.first_seen_at,
            "last_seen_at": f.last_seen_at,
            "observation_count": f.observation_count,
            "finding_confidence": f.finding_confidence,
            "priority_band": f.priority_band,
            "sla_status": f.sla_status,
        } for f in findings],
        "meta": {
            "asset_id": asset_id,
            "total": total_count,
            "page": page,
            "page_size": page_size,
        }
    })


@bp.route("/api/v1/schedules/<sched_id>/pause", methods=["POST"])
@csrf.exempt
@require_scope("assets:write")
def api_v1_schedule_pause(sched_id):
    """
    S3-GAP-005: Pause monitoring schedule.

    Pauses the schedule for a configurable duration (default 24h, max 720h).
    Body: {"hours": 24}  (optional, defaults to 24)

    Object-level authorization: schedule must belong to the authenticated tenant.
    RBAC: analyst or admin (assets:write scope).
    Audit-logged.
    """
    tenant_id = g.tenant_id
    user_id = getattr(g, "user_id", "")

    sched = repository.get_scheduled_scan(sched_id, tenant_id=tenant_id)
    if not sched:
        return jsonify({"error": "Not found", "detail": "Schedule not found or access denied"}), 404

    data = request.get_json(silent=True) or {}
    try:
        pause_hours = max(1, min(720, int(data.get("hours", 24))))
    except (TypeError, ValueError):
        return jsonify({"error": "Bad request", "detail": "'hours' must be a positive integer"}), 400

    from datetime import datetime, timezone, timedelta
    paused_until = (datetime.now(timezone.utc) + timedelta(hours=pause_hours)).isoformat()
    sched.paused_until = paused_until
    repository.update_scheduled_scan(sched)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_username=getattr(g, "username", user_id),
        action="schedule_paused",
        resource_type="scheduled_scan",
        resource_id=sched_id,
        result="success",
        metadata={"paused_until": paused_until, "hours": pause_hours}
    )
    return jsonify({
        "data": {"schedule_id": sched_id, "paused_until": paused_until, "hours": pause_hours},
        "meta": {"status": "paused"}
    })


@bp.route("/api/v1/schedules/<sched_id>/resume", methods=["POST"])
@csrf.exempt
@require_scope("assets:write")
def api_v1_schedule_resume(sched_id):
    """
    S3-GAP-005: Resume a paused monitoring schedule.

    Clears the paused_until timestamp, allowing the schedule to fire on the
    next dispatcher cycle.

    Object-level authorization: schedule must belong to the authenticated tenant.
    RBAC: analyst or admin (assets:write scope).
    Audit-logged.
    """
    tenant_id = g.tenant_id
    user_id = getattr(g, "user_id", "")

    sched = repository.get_scheduled_scan(sched_id, tenant_id=tenant_id)
    if not sched:
        return jsonify({"error": "Not found", "detail": "Schedule not found or access denied"}), 404

    sched.paused_until = None
    repository.update_scheduled_scan(sched)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_username=getattr(g, "username", user_id),
        action="schedule_resumed",
        resource_type="scheduled_scan",
        resource_id=sched_id,
        result="success",
        metadata={"schedule_id": sched_id}
    )
    return jsonify({
        "data": {"schedule_id": sched_id, "paused_until": None},
        "meta": {"status": "resumed"}
    })
