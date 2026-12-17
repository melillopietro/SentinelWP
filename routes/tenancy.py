"""User and tenant lifecycle: user creation/deletion and tenant offboarding."""
from flask import request, redirect, url_for, session, flash, abort
from core import repository
from core.auth import create_user
from core.models import UserRole, UserStatus
from core.authorization import login_required, admin_required, platform_admin_required
from routes.blueprint import LegacyEndpointBlueprint

bp = LegacyEndpointBlueprint("tenancy", __name__)


@bp.route("/user/create", methods=["POST"])
@admin_required
def create_user_route():
    tenant_id = session.get("tenant_id", "default-tenant")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    email = request.form.get("email", "").strip()
    role = request.form.get("role", "viewer")
    if not username or not password:
        flash("Username and password required.", "error")
        return redirect(url_for("settings"))
    if repository.get_user_by_username(username):
        flash("Username already exists.", "error")
        return redirect(url_for("settings"))

    user = create_user(username=username, password=password, email=email,
                        role=UserRole(role), status=UserStatus.ACTIVE)
    user.tenant_id = tenant_id
    repository.save_user(user)

    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="user_created",
        resource_type="user",
        resource_id=user.id,
        metadata={"username": username, "role": role}
    )

    flash(f"User {username} created successfully.", "success")
    return redirect(url_for("settings"))


@bp.route("/user/<user_id>/delete", methods=["POST"])
@admin_required
def delete_user_route(user_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    if user_id == session.get("user_id"):
        flash("Cannot delete your own active administrator account.", "error")
        return redirect(url_for("settings"))

    target_user = repository.get_user_by_id(user_id, tenant_id=tenant_id)
    if not target_user:
        abort(404)

    repository.delete_user(user_id, tenant_id=tenant_id)
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action="user_deleted",
        resource_type="user",
        resource_id=user_id,
        metadata={"username": target_user.username}
    )

    flash("User account deleted.", "success")
    return redirect(url_for("settings"))


@bp.route("/tenants/<tenant_id>/offboard", methods=["POST"])
@login_required
@platform_admin_required
def offboard_tenant(tenant_id):
    from core.tenant_lifecycle import soft_delete_tenant, hard_delete_tenant
    action = request.form.get("action", "soft")
    reason = request.form.get("reason", "")
    confirmation = request.form.get("confirmation", "")
    try:
        if action == "hard":
            result = hard_delete_tenant(tenant_id, actor_id=session.get("user_id", "admin"), confirmation=confirmation)
            flash(f"Tenant permanently deleted ({result.get('purged_scans', 0)} scans removed).", "warning")
        else:
            result = soft_delete_tenant(tenant_id, actor_id=session.get("user_id", "admin"), reason=reason)
            flash("Tenant offboarded successfully.", "success")
    except Exception as e:
        flash(f"Offboarding failed: {e}", "danger")
    return redirect(url_for("settings"))
