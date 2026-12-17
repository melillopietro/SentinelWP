"""Asset inventory: assets, business units, asset favicon and scan
authorizations."""
import logging
from datetime import datetime, timezone
from flask import current_app, render_template, request, redirect, url_for, session, flash, abort
from core import repository
from routes.common import _business_unit_code_taken, _tenant_user_names
from core.models import Asset, ScanAuthorization
from core.canonical import canonicalize_url
from core.authorization import login_required, analyst_required, admin_required
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("assets", __name__)


# --- Routes: Asset Inventory ---
@bp.route("/assets")
@login_required
def assets():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "query": request.args.get("q", "").strip(),
        "environment": request.args.get("environment", "").strip(),
        "criticality": request.args.get("criticality", "").strip(),
        "authorization_status": request.args.get("authorization_status", "").strip(),
        "monitoring": request.args.get("monitoring", "").strip(),
    }
    asset_list = repository.list_assets(tenant_id=tenant_id, filters=filters)
    # SWP-09: derive live authorization status from active windows (not stale column).
    for asset in asset_list:
        try:
            active = repository.get_active_authorization(asset.id, tenant_id=tenant_id)
            live_status = "authorized" if active else "unauthorized"
            if active and active.valid_until:
                # Surface near-expiry as expired only when window already passed (handled by get_active).
                pass
            if not active:
                # Distinguish expired vs never-authorized when a past auth exists.
                prior = repository.list_scan_authorizations(asset_id=asset.id, tenant_id=tenant_id)
                if prior:
                    live_status = "expired"
            if asset.authorization_status != live_status:
                repository.update_asset(asset.id, tenant_id=tenant_id, authorization_status=live_status)
                asset.authorization_status = live_status
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    active_tab = request.args.get("tab", "inventory")
    business_units = []
    open_dq_issues = []
    resolved_dq_issues = []
    technology_catalog = []
    technology_assets = []
    technology_drill = None
    try:
        business_units = repository.list_business_units(tenant_id)
        dq_issues = repository.list_data_quality_issues(tenant_id, unresolved_only=False)
        open_dq_issues = [i for i in dq_issues if not i.resolved_at]
        resolved_dq_issues = [i for i in dq_issues if i.resolved_at]
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    tech_type_filter = request.args.get("type_filter", "").strip()
    tech_q = request.args.get("tech_q", "").strip().lower()
    drill_name = request.args.get("name", "").strip()
    drill_type = request.args.get("component_type", "").strip()
    drill_version = request.args.get("version", "").strip()
    technology_count = 0
    try:
        full_catalog = repository.aggregate_technology_catalog(tenant_id)
        technology_count = len(full_catalog)
        if active_tab == "technologies":
            if tech_type_filter:
                technology_catalog = [t for t in full_catalog if t.technology_type == tech_type_filter]
            else:
                technology_catalog = list(full_catalog)
            if tech_q:
                technology_catalog = [
                    t
                    for t in technology_catalog
                    if tech_q in t.name.lower()
                    or tech_q in (t.version or "").lower()
                    or tech_q in t.type_label.lower()
                ]
            if drill_name and drill_type:
                technology_drill = {
                    "name": drill_name,
                    "technology_type": drill_type,
                    "version": drill_version or None,
                    "type_label": repository._technology_type_label(drill_type),
                }
                technology_assets = repository.list_assets_by_technology(
                    tenant_id,
                    technology_type=drill_type,
                    name=drill_name,
                    version=drill_version or None,
                )
    except Exception:
        logger.exception("Technology inventory view failed for tenant %s", tenant_id)

    return render_template(
        "assets.html",
        assets=asset_list,
        filters=filters,
        active_tab=active_tab,
        business_units=business_units,
        open_dq_issues=open_dq_issues,
        resolved_dq_issues=resolved_dq_issues,
        technology_catalog=technology_catalog,
        technology_count=technology_count,
        technology_assets=technology_assets,
        technology_drill=technology_drill,
        tech_type_filter=tech_type_filter,
        tech_q=tech_q,
        user_names=_tenant_user_names(tenant_id) if active_tab in ("bu", "units") else {},
    )


@bp.route("/business-units/create", methods=["POST"])
@analyst_required
def create_business_unit():
    """SWP-10: UI path to create Business Units (API already existed)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    name = request.form.get("name", "").strip()
    code = request.form.get("code", "").strip().upper()
    criticality = request.form.get("criticality", "medium").strip().lower()
    if criticality not in ("critical", "high", "medium", "low"):
        criticality = "medium"
    if not name or not code:
        flash("Business Unit name and code are required.", "error")
        return redirect(url_for("assets", tab="units"))
    if _business_unit_code_taken(tenant_id, code):
        flash(f"A Business Unit with code '{code}' already exists.", "error")
        return redirect(url_for("assets", tab="units"))
    from core.models import BusinessUnit
    bu = BusinessUnit(
        tenant_id=tenant_id,
        name=name,
        code=code,
        criticality=criticality,
        owner_user_id=session.get("user_id"),
    )
    repository.save_business_unit(bu)
    flash(f"Business Unit '{name}' created.", "success")
    return redirect(url_for("assets", tab="units"))


@bp.route("/business-units/<bu_id>/edit", methods=["POST"])
@analyst_required
def edit_business_unit(bu_id):
    """Update Business Unit name/criticality (code immutable)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    name = request.form.get("name", "").strip()
    criticality = request.form.get("criticality", "medium").strip().lower()
    if not name:
        flash("Business Unit name is required.", "error")
        return redirect(url_for("assets", tab="units"))
    updated = repository.update_business_unit(bu_id, tenant_id, name=name, criticality=criticality)
    if not updated:
        flash("Business Unit not found.", "error")
    else:
        flash(f"Business Unit '{updated.name}' updated.", "success")
    return redirect(url_for("assets", tab="units"))


@bp.route("/business-units/<bu_id>/delete", methods=["POST"])
@admin_required
def delete_business_unit_route(bu_id):
    """Delete BU only when no assets are assigned (safe guard)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    ok, message = repository.delete_business_unit(bu_id, tenant_id)
    flash(message, "success" if ok else "error")
    return redirect(url_for("assets", tab="units"))


@bp.route("/asset/new")
@analyst_required
def new_asset():
    tenant_id = session.get("tenant_id", "default-tenant")
    business_units = repository.list_business_units(tenant_id)
    return render_template("asset_form.html", asset=None, business_units=business_units)


@bp.route("/asset/create", methods=["POST"])
@analyst_required
def create_asset():
    tenant_id = session.get("tenant_id", "default-tenant")
    target_url = request.form.get("target_url", "").strip()
    if not target_url:
        flash("Target URL is required.", "error")
        return redirect(url_for("new_asset"))

    canonical_url, hostname = canonicalize_url(target_url)
    if not canonical_url:
        flash("Invalid target URL format.", "error")
        return redirect(url_for("new_asset"))

    existing = repository.get_asset_by_url(tenant_id, canonical_url)
    if existing:
        flash(f"Asset '{canonical_url}' is already registered in your inventory.", "warning")
        return redirect(url_for("asset_detail", asset_id=existing.id))

    display_name = request.form.get("display_name", "").strip() or hostname
    business_owner = request.form.get("business_owner", "").strip()
    technical_owner = request.form.get("technical_owner", "").strip()
    environment = request.form.get("environment", "production").strip().lower()
    internet_exposure = request.form.get("internet_exposure", "external").strip().lower()
    criticality = request.form.get("criticality", "medium").strip().lower()
    data_classification = request.form.get("data_classification", "confidential").strip().lower()
    tags = request.form.get("tags", "").strip()
    business_unit_id = request.form.get("business_unit_id", "").strip() or None
    if business_unit_id and not repository.get_business_unit(business_unit_id, tenant_id):
        business_unit_id = None

    asset = Asset(
        tenant_id=tenant_id,
        canonical_url=canonical_url,
        hostname=hostname,
        display_name=display_name,
        business_owner=business_owner,
        technical_owner=technical_owner,
        environment=environment,
        internet_exposure=internet_exposure,
        criticality=criticality,
        data_classification=data_classification,
        tags=tags,
        business_unit_id=business_unit_id,
        status="active"
    )
    repository.save_asset(asset)

    # Optional initial authorization
    grant_auth = request.form.get("grant_auth") == "1"
    auth_valid_until = request.form.get("auth_valid_until", "").strip()
    if grant_auth and auth_valid_until:
        budget = int(request.form.get("auth_request_budget", 1000))
        auth = ScanAuthorization(
            tenant_id=tenant_id,
            asset_id=asset.id,
            status="active",
            allowed_profiles="safe_active,passive",
            request_budget=budget,
            valid_from=datetime.now(timezone.utc).isoformat(),
            valid_until=auth_valid_until,
            approved_by=session.get("username", "admin"),
            notes="Granted on asset registration."
        )
        repository.save_scan_authorization(auth)
        repository.update_asset(asset.id, tenant_id=tenant_id, authorization_status="authorized", authorization_review_date=auth_valid_until)
        asset.authorization_status = "authorized"

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="asset_created",
        resource_type="asset",
        resource_id=asset.id,
        metadata={"canonical_url": canonical_url, "hostname": hostname, "environment": environment}
    )

    flash(f"Asset '{display_name}' registered successfully.", "success")
    return redirect(url_for("asset_detail", asset_id=asset.id))


@bp.route("/asset/<asset_id>/favicon")
@login_required
def asset_favicon(asset_id):
    """Serve a cached favicon for a tenant-owned asset (safe CDN / SSRF-gated)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)
    try:
        from core.favicon_proxy import resolve_favicon
        data, ctype = resolve_favicon(
            getattr(asset, "canonical_url", "") or "",
            getattr(asset, "hostname", "") or "",
        )
    except Exception:
        abort(404)
    resp = current_app.response_class(data, mimetype=ctype or "image/png")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@bp.route("/asset/<asset_id>")
@login_required
def asset_detail(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    scans = repository.list_scans(limit=100, filters={"asset_id": asset_id, "tenant_id": tenant_id})
    findings = repository.get_findings_for_asset(asset_id, tenant_id=tenant_id)
    authorizations = repository.list_scan_authorizations(asset_id=asset_id, tenant_id=tenant_id)
    active_auth = repository.get_active_authorization(asset_id, tenant_id=tenant_id)
    # SWP-09 / residual B: keep Asset 360 badge aligned with live authorization window.
    try:
        live_status = "authorized" if active_auth else "unauthorized"
        if not active_auth and authorizations:
            live_status = "expired"
        if asset.authorization_status != live_status:
            repository.update_asset(asset_id, tenant_id=tenant_id, authorization_status=live_status)
            asset.authorization_status = live_status
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    latest_scan = next((s for s in scans if (s.status.value if hasattr(s.status, "value") else str(s.status)) == "completed"), None)
    active_tab = request.args.get("tab", "overview")
    technologies = []
    monitoring_policy = None
    try:
        technologies = repository.list_technologies_for_asset(asset_id, tenant_id=tenant_id)
        monitoring_policy = repository.get_monitoring_policy(asset_id, tenant_id=tenant_id)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    return render_template(
        "asset_detail.html",
        asset=asset,
        scans=scans,
        findings=findings,
        authorizations=authorizations,
        active_auth=active_auth,
        latest_scan=latest_scan,
        technologies=technologies,
        monitoring_policy=monitoring_policy,
        active_tab=active_tab,
    )


@bp.route("/asset/<asset_id>/edit")
@analyst_required
def edit_asset_view(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)
    business_units = repository.list_business_units(tenant_id)
    return render_template("asset_form.html", asset=asset, business_units=business_units)


@bp.route("/asset/<asset_id>/edit", methods=["POST"])
@analyst_required
def edit_asset(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    business_unit_id = request.form.get("business_unit_id", "").strip() or None
    if business_unit_id and not repository.get_business_unit(business_unit_id, tenant_id):
        business_unit_id = None

    updates = {
        "display_name": request.form.get("display_name", "").strip() or asset.hostname,
        "business_owner": request.form.get("business_owner", "").strip(),
        "technical_owner": request.form.get("technical_owner", "").strip(),
        "environment": request.form.get("environment", "production").strip().lower(),
        "internet_exposure": request.form.get("internet_exposure", "external").strip().lower(),
        "criticality": request.form.get("criticality", "medium").strip().lower(),
        "data_classification": request.form.get("data_classification", "confidential").strip().lower(),
        "tags": request.form.get("tags", "").strip(),
        "business_unit_id": business_unit_id,
    }
    repository.update_asset(asset_id, tenant_id=tenant_id, **updates)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="asset_updated",
        resource_type="asset",
        resource_id=asset_id,
        metadata={"updates": list(updates.keys())}
    )

    flash("Asset details updated successfully.", "success")
    return redirect(url_for("asset_detail", asset_id=asset_id))


@bp.route("/asset/<asset_id>/delete", methods=["POST"])
@admin_required
def delete_asset_route(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    repository.delete_asset(asset_id, tenant_id=tenant_id, hard=False)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="asset_deleted",
        resource_type="asset",
        resource_id=asset_id,
        metadata={"canonical_url": asset.canonical_url, "hostname": asset.hostname}
    )

    flash(f"Asset '{asset.display_name or asset.hostname}' decommissioned.", "success")
    return redirect(url_for("assets"))


@bp.route("/asset/<asset_id>/authorize", methods=["POST"])
@analyst_required
def authorize_asset_route(asset_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    asset = repository.get_asset(asset_id, tenant_id=tenant_id)
    if not asset:
        abort(404)

    valid_until = request.form.get("valid_until", "").strip()
    if not valid_until:
        flash("Valid Until expiration date/time is required.", "error")
        return redirect(url_for("asset_detail", asset_id=asset_id))

    try:
        budget = int(request.form.get("request_budget", 1000))
    except (ValueError, TypeError):
        budget = 1000

    allowed_profiles = request.form.get("allowed_profiles", "safe_active,passive").strip()
    notes = request.form.get("notes", "").strip()

    auth = ScanAuthorization(
        tenant_id=tenant_id,
        asset_id=asset_id,
        status="active",
        allowed_profiles=allowed_profiles,
        request_budget=budget,
        valid_from=datetime.now(timezone.utc).isoformat(),
        valid_until=valid_until,
        approved_by=session.get("username", "admin"),
        notes=notes
    )
    repository.save_scan_authorization(auth)
    repository.update_asset(
        asset_id,
        tenant_id=tenant_id,
        authorization_status="authorized",
        authorization_review_date=valid_until
    )

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_authorization_granted",
        resource_type="scan_authorization",
        resource_id=auth.id,
        metadata={"asset_id": asset_id, "valid_until": valid_until, "budget": budget}
    )

    flash("Scan authorization granted successfully.", "success")
    return redirect(url_for("asset_detail", asset_id=asset_id))


@bp.route("/authorization/<auth_id>/revoke", methods=["POST"])
@analyst_required
def revoke_authorization_route(auth_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    auth = repository.get_scan_authorization(auth_id, tenant_id=tenant_id)
    if not auth:
        abort(404)

    repository.revoke_scan_authorization(auth_id, tenant_id=tenant_id)
    remaining_active = repository.get_active_authorization(auth.asset_id, tenant_id=tenant_id)
    if not remaining_active:
        repository.update_asset(auth.asset_id, tenant_id=tenant_id, authorization_status="unauthorized")

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="scan_authorization_revoked",
        resource_type="scan_authorization",
        resource_id=auth_id,
        metadata={"asset_id": auth.asset_id}
    )

    flash("Scan authorization revoked.", "success")
    return redirect(url_for("asset_detail", asset_id=auth.asset_id))
