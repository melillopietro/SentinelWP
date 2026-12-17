"""Administration: settings, ticketing integrations, users, audit log and
database maintenance routes."""
import os
import logging
from datetime import datetime, timezone
import uuid
from flask import render_template, request, redirect, url_for, session, flash, send_file, abort
import io
from config import validate_admin_password
from core import repository
from core.auth import verify_password, hash_password
from core.authorization import login_required, admin_required, platform_admin_required
from core.integrations import ticketing
from core.integrations.http import IntegrationError
from reports.generator import import_full_db_excel
from core.update_checker import check_for_updates
from routes.common import (
    _audit_ticketing,
    _bind_session_to_user,
)
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("admin", __name__)


def _integrations_private_network_allowed() -> bool:
    from core.integrations.http import private_network_allowed
    return private_network_allowed()


def _integrations_tab():
    return redirect(url_for("settings", tab="integrations"))


def _tenant_ticketing_integration(integration_id: str):
    tenant_id = session.get("tenant_id", "default-tenant")
    integ = repository.get_integration(integration_id, tenant_id=tenant_id)
    if not integ or (integ.type or "").lower() not in ticketing.TICKETING_TYPES:
        abort(404)
    return tenant_id, integ


# --- Routes: Audit Log (Admin Only) ---
@bp.route("/audit")
@admin_required
def audit_log():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "actor_username": request.args.get("actor", "").strip(),
        "action": request.args.get("action", "").strip(),
        "result": request.args.get("result", "").strip(),
    }
    events = repository.list_audit_events(tenant_id=tenant_id, limit=200, filters=filters)
    return render_template("audit.html", events=events, filters=filters)


@bp.route("/admin/export-db")
@admin_required
def admin_export_db():
    """Export full unique scan database as a multi-sheet Excel file (Admin only, tenant scoped)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    try:
        from reports.generator import generate_full_db_excel_export
        scans = repository.list_scans(limit=5000, filters={"tenant_id": tenant_id})
        for s in scans:
            s.findings = repository.get_findings_for_scan(s.id, tenant_id=tenant_id)
        excel_bytes = generate_full_db_excel_export(scans)
        filename = f"SentinelWP_Database_Export_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M')}.xlsx"
        return send_file(
            io.BytesIO(excel_bytes),
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name=filename
        )
    except Exception as e:
        flash(f"Database export failed: {str(e)[:200]}", "error")
        return redirect(url_for("dashboard"))


# --- Routes: User & System Settings Panel ---
@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    tenant_id = session.get("tenant_id", "default-tenant")
    user = repository.get_user_by_id(session.get("user_id"), tenant_id=tenant_id)
    users = repository.list_users(tenant_id=tenant_id) if session.get("role") == "admin" else []

    if request.method == "POST":
        action = request.form.get("action")
        if action == "change_password":
            old_pass = request.form.get("old_password", "")
            new_pass = request.form.get("new_password", "")
            confirm_pass = request.form.get("confirm_password", "")
            if not user or not verify_password(old_pass, user.password_hash):
                flash("Current password incorrect.", "error")
            elif not validate_admin_password(new_pass)[0]:
                flash(validate_admin_password(new_pass)[1], "error")
            elif new_pass != confirm_pass:
                flash("New passwords do not match.", "error")
            else:
                new_hash = hash_password(new_pass)
                repository.update_user(user.id, tenant_id=tenant_id, password_hash=new_hash)
                # Other sessions of this user are invalidated; keep the current one.
                user.password_hash = new_hash
                _bind_session_to_user(user)
                repository.log_audit_event(
                    tenant_id=tenant_id,
                    actor_user_id=user.id,
                    actor_username=user.username,
                    action="password_changed",
                    resource_type="user",
                    resource_id=user.id,
                    result="success"
                )
                flash("Password successfully updated.", "success")
            return redirect(url_for("settings"))

    active_tab = request.args.get("tab", "general")

    api_keys = []
    if session.get("role") in ("admin", "analyst"):
        try:
            api_keys = repository.list_api_keys(tenant_id)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    audit_events = []
    pending_access_requests = []
    if session.get("role") == "admin":
        try:
            audit_events = repository.list_audit_events(tenant_id=tenant_id, limit=50)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
        try:
            # Requests are filed under the tenant they target (see _access_request_tenant).
            pending_access_requests = repository.list_pending_access_requests(tenant_id=tenant_id, limit=50)
        except Exception:
            pending_access_requests = []

    db_stats = {}
    ticketing_integrations = []
    if session.get("role") == "admin":
        try:
            db_stats = repository.get_database_stats(tenant_id=tenant_id)
        except Exception:
            db_stats = {}
        try:
            ticketing_integrations = ticketing.list_ticketing_integrations(repository, tenant_id)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    update_info = check_for_updates(force=False)
    return render_template(
        "settings.html",
        user=user,
        users=users,
        update_info=update_info,
        active_tab=active_tab,
        api_keys=api_keys,
        audit_events=audit_events,
        pending_access_requests=pending_access_requests,
        db_stats=db_stats,
        ticketing_integrations=ticketing_integrations,
        ticketing_labels=ticketing.TYPE_LABELS,
        has_credential=ticketing.has_credential,
        private_network_allowed=_integrations_private_network_allowed(),
    )


@bp.route("/settings/integrations", methods=["POST"])
@admin_required
def create_ticketing_integration():
    tenant_id = session.get("tenant_id", "default-tenant")
    try:
        integ = ticketing.build_integration(request.form, tenant_id=tenant_id)
    except IntegrationError as exc:
        flash(f"Integration not saved: {exc}", "error")
        return _integrations_tab(), 400
    repository.create_integration(integ)
    _audit_ticketing(tenant_id, "integration_created", "integration", integ.id,
                     integration_type=integ.type, url=integ.config_reference.get("url", ""))
    flash(f"{integ.name} saved. Use Test connection to check it.", "success")
    return _integrations_tab()


@bp.route("/settings/integrations/<integration_id>", methods=["POST"])
@admin_required
def update_ticketing_integration(integration_id):
    tenant_id, integ = _tenant_ticketing_integration(integration_id)
    try:
        integ = ticketing.build_integration(request.form, tenant_id=tenant_id, existing=integ)
    except IntegrationError as exc:
        flash(f"Integration not saved: {exc}", "error")
        return _integrations_tab(), 400
    repository.update_integration(integ)
    _audit_ticketing(tenant_id, "integration_updated", "integration", integ.id, integration_type=integ.type,
                     url=integ.config_reference.get("url", ""), enabled=integ.enabled,
                     credential_changed=bool((request.form.get("secret") or "").strip()))
    flash(f"{integ.name} updated.", "success")
    return _integrations_tab()


@bp.route("/settings/integrations/<integration_id>/test", methods=["POST"])
@admin_required
def test_ticketing_integration(integration_id):
    tenant_id, integ = _tenant_ticketing_integration(integration_id)
    try:
        message = ticketing.get_adapter(integ).test_connection()
    except IntegrationError as exc:
        _audit_ticketing(tenant_id, "integration_test", "integration", integ.id, result="failure", error=str(exc))
        flash(f"{integ.name}: connection failed. {exc}", "error")
        return _integrations_tab()
    _audit_ticketing(tenant_id, "integration_test", "integration", integ.id)
    flash(f"{integ.name}: {message}.", "success")
    return _integrations_tab()


@bp.route("/settings/integrations/<integration_id>/delete", methods=["POST"])
@admin_required
def delete_ticketing_integration(integration_id):
    tenant_id, integ = _tenant_ticketing_integration(integration_id)
    repository.delete_integration(integ.id, tenant_id)
    _audit_ticketing(tenant_id, "integration_deleted", "integration", integ.id, integration_type=integ.type)
    flash(f"{integ.name} deleted. Existing tickets stay in {ticketing.TYPE_LABELS[integ.type]}.", "success")
    return _integrations_tab()


@bp.route("/admin/access-request/<event_id>/handle", methods=["POST"])
@admin_required
def handle_access_request(event_id):
    """Mark a pending password-reset or account-access request as handled."""
    tenant_id = session.get("tenant_id")
    events = repository.list_audit_events(tenant_id=tenant_id, limit=500) if tenant_id else []
    target = next((e for e in events if e.id == event_id and e.tenant_id == tenant_id), None)
    if not target or target.action not in ("password_reset_requested", "account_access_requested"):
        flash("Access request not found.", "error")
        return redirect(url_for("settings", tab="requests"))

    handled_action = (
        "password_reset_handled"
        if target.action == "password_reset_requested"
        else "account_access_handled"
    )
    repository.log_audit_event(
        tenant_id=tenant_id,
        actor_user_id=session.get("user_id", ""),
        actor_username=session.get("username", ""),
        action=handled_action,
        resource_type="access_request",
        resource_id=event_id,
        metadata={"requester": target.actor_username, "original_action": target.action},
    )
    flash("Request marked as handled.", "success")
    return redirect(url_for("settings", tab="requests"))


@bp.route("/users")
@admin_required
def user_management():
    return redirect(url_for("settings"))


@bp.route("/admin/import-db", methods=["POST"])
@admin_required
def admin_import_db():
    """Import full scan database from uploaded Excel file (Admin only)."""
    file = request.files.get("import_file")
    if not file or not file.filename:
        flash("No file selected for import.", "error")
        return redirect(url_for("settings"))
    if not file.filename.lower().endswith((".xlsx", ".xls")):
        flash("Invalid file format. Please upload an Excel (.xlsx) file.", "error")
        return redirect(url_for("settings"))
    try:
        scans_count, findings_count = import_full_db_excel(
            file.read(), repository, tenant_id=session.get("tenant_id", "default-tenant")
        )
        repository.log_audit_event(
            tenant_id=session.get("tenant_id", "default-tenant"),
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="database_imported",
            resource_type="database",
            metadata={"scans_count": scans_count, "findings_count": findings_count}
        )
        flash(f"Database import complete! Successfully imported {scans_count} scan(s) and {findings_count} finding(s).", "success")
    except Exception as e:
        flash(f"Database import failed: {str(e)}", "error")
    return redirect(url_for("settings"))


@bp.route("/admin/purge-db", methods=["POST"])
@admin_required
def admin_purge_db():
    tenant_id = session.get("tenant_id", "default-tenant")
    confirm_text = (request.form.get("confirm_text", "") or request.form.get("confirm_purge", "")).strip().upper()
    if confirm_text != "PURGE":
        flash("Database purge cancelled: Type 'PURGE' to confirm deletion.", "error")
        return redirect(url_for("settings", tab="database"))
    try:
        scans_count, findings_count = repository.purge_all_scans_and_findings(tenant_id=tenant_id)
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="database_purged",
            resource_type="database",
            metadata={"scans_purged": scans_count, "findings_purged": findings_count}
        )
        flash(f"Database archive purged! Successfully deleted {scans_count} scan record(s) and {findings_count} finding(s).", "success")
    except Exception as e:
        flash(f"Database purge failed: {str(e)}", "error")
    return redirect(url_for("settings", tab="database"))


@bp.route("/admin/database/export", methods=["GET"])
@platform_admin_required
def admin_database_export():
    """Download live SQLite database backup snapshot (.db)."""
    import shutil
    import tempfile
    from config import DATABASE_PATH

    if not os.path.exists(DATABASE_PATH):
        flash("Database file not found.", "error")
        return redirect(url_for("settings", tab="database"))

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    tmp.close()
    try:
        try:
            conn = repository._get_conn()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
        shutil.copy2(DATABASE_PATH, tmp.name)
        repository.log_audit_event(
            tenant_id=session.get("tenant_id", "default-tenant"),
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", "admin"),
            action="database_exported",
            resource_type="database",
            resource_id="wsa.db",
            result="success",
        )
        return send_file(
            tmp.name,
            as_attachment=True,
            download_name=f"sentinelwp_backup_{ts}.db",
            mimetype="application/x-sqlite3",
        )
    except Exception as exc:
        logger.exception("Database export failed: %s", exc)
        flash(f"Export failed: {exc}", "error")
        return redirect(url_for("settings", tab="database"))


@bp.route("/admin/database/import", methods=["POST"])
@platform_admin_required
def admin_database_import():
    """Upload and restore SQLite database snapshot with format validation."""
    import shutil
    from config import DATABASE_PATH

    if not request.form.get("confirm_replace"):
        flash("Restore cancelled: confirmation checkbox required.", "error")
        return redirect(url_for("settings", tab="database"))

    file = request.files.get("database_file")
    if not file or not file.filename:
        flash("No database file uploaded.", "error")
        return redirect(url_for("settings", tab="database"))

    header = file.read(16)
    if not header.startswith(b"SQLite format 3\x00"):
        flash("Invalid database format: file is not a valid SQLite 3 database.", "error")
        return redirect(url_for("settings", tab="database"))
    file.seek(0)

    try:
        backup_path = f"{DATABASE_PATH}.pre_import_{uuid.uuid4().hex[:6]}.bak"
        if os.path.exists(DATABASE_PATH):
            shutil.copy2(DATABASE_PATH, backup_path)
        repository.reset_conn()
        file.save(DATABASE_PATH)
        repository.init_db()
        repository.log_audit_event(
            tenant_id=session.get("tenant_id", "default-tenant"),
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", "admin"),
            action="database_imported",
            resource_type="database",
            resource_id="wsa.db",
            result="success",
            metadata={"pre_import_backup": backup_path, "format": "sqlite"},
        )
        flash("Database snapshot restored successfully.", "success")
    except Exception as exc:
        logger.exception("Database import failed: %s", exc)
        flash(f"Database import failed: {exc}", "error")
    return redirect(url_for("settings", tab="database"))


@bp.route("/admin/database/purge", methods=["POST"])
@admin_required
def admin_database_purge_retention():
    """Retention purge: scans older than 30/90 days (tenant-scoped)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    mode = (request.form.get("purge_mode") or "").strip()
    try:
        if mode == "30":
            scans_n, findings_n = repository.purge_scans_older_than(30, tenant_id=tenant_id)
            label = "older than 30 days"
        elif mode == "90":
            scans_n, findings_n = repository.purge_scans_older_than(90, tenant_id=tenant_id)
            label = "older than 90 days"
        elif mode == "all":
            confirm = (request.form.get("confirm_text") or "").strip().upper()
            if confirm != "PURGE":
                flash("Full purge cancelled: type PURGE to confirm.", "error")
                return redirect(url_for("settings", tab="database"))
            scans_n, findings_n = repository.purge_all_scans_and_findings(tenant_id=tenant_id)
            label = "(all scans/findings)"
        else:
            flash("Unknown purge mode.", "error")
            return redirect(url_for("settings", tab="database"))

        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action="database_retention_purged",
            resource_type="database",
            metadata={"mode": mode, "scans": scans_n, "findings": findings_n},
        )
        flash(f"Purged {scans_n} scan(s) and {findings_n} finding(s) {label}.", "success")
    except Exception as exc:
        flash(f"Retention purge failed: {exc}", "error")
    return redirect(url_for("settings", tab="database"))


@bp.route("/admin/database/reset", methods=["POST"])
@admin_required
def admin_database_reset():
    """Reset operational tables; keep users, assets, API keys. Requires RESET-CONFIRM."""
    tenant_id = session.get("tenant_id", "default-tenant")
    confirm_text = (request.form.get("confirmation") or "").strip()
    if confirm_text != "RESET-CONFIRM":
        flash("Reset aborted: confirmation phrase did not match 'RESET-CONFIRM'.", "error")
        return redirect(url_for("settings", tab="database"))
    try:
        counts = repository.reset_operational_tables(tenant_id=tenant_id)
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", "admin"),
            action="database_reset",
            resource_type="database",
            resource_id="wsa.db",
            result="success",
            metadata={"cleared": counts},
        )
        flash("Operational data wiped successfully (users, assets, and settings preserved).", "success")
    except Exception as exc:
        logger.exception("Database reset failed: %s", exc)
        flash(f"Database reset failed: {exc}", "error")
    return redirect(url_for("settings", tab="database"))
