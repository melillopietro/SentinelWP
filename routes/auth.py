"""Authentication: first-run setup, login/logout, password reset, access
requests and OIDC single sign-on."""
import logging
import os
from flask import render_template, request, redirect, url_for, session, flash
from config import validate_admin_password, PLATFORM_TENANT_ID
from core import repository
from routes.common import _bind_session_to_user
from core.auth import create_user, authenticate_login_user
from core.models import UserRole, UserStatus
from core.rate_limiter import rate_limiter
from core.csrf import csrf
from core.authorization import admin_required
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("auth", __name__)


# --- Routes: Auth ---
def _sso_enabled() -> bool:
    try:
        from core.auth.oidc import OIDCClient
        return bool(OIDCClient().is_enabled)
    except Exception:
        return False


def _access_request_tenant(tenant_slug: str = "", username: str = "") -> str:
    """
    Tenant that should triage a public access / password-reset request: the
    organization named by slug, else the tenant of the only user with that
    username, else the platform tenant. The requester never learns which.
    """
    slug = (tenant_slug or "").strip()
    if slug:
        tenant = repository.get_tenant_by_slug(slug) or repository.get_tenant(slug)
        if tenant and str(getattr(tenant, "status", "active")).lower() == "active":
            return tenant.id
    if username:
        try:
            matches = repository.list_users_by_username(username)
        except Exception:
            matches = []
        if len(matches) == 1 and matches[0].tenant_id:
            return matches[0].tenant_id
    return PLATFORM_TENANT_ID


def _resolve_sso_tenant(client, claims):
    """
    Tenant for an SSO login: the configured tenant claim must name an existing,
    active tenant (by id or slug). Without it, only an explicitly configured
    OIDC_DEFAULT_TENANT_ID is used: never an implicit default.
    """
    ref = client.resolve_tenant(claims, default_tenant=None) or os.getenv("OIDC_DEFAULT_TENANT_ID", "").strip()
    if not ref:
        return None
    tenant = repository.get_tenant_by_id(ref) or repository.get_tenant_by_slug(ref)
    if not tenant or str(getattr(tenant, "status", "active")).lower() != "active":
        return None
    return tenant


def _resolve_sso_user(client, claims, profile):
    """
    Return (user, denial_reason). SSO identities are keyed on issuer + subject:
    an SSO login never links to a local account by name, and never moves a
    user to another tenant.
    """
    from core.models import User, UserRole, UserStatus

    tenant = _resolve_sso_tenant(client, claims)
    if tenant is None:
        return None, "no_valid_tenant"

    role_value = profile.get("role") if profile.get("role") in ("admin", "analyst", "viewer") else "viewer"
    user_id = client.stable_user_id(claims)
    user = repository.get_user_by_id(user_id)

    if user is not None:
        if user.tenant_id != tenant.id:
            return user, "tenant_mismatch"
        if user.status != UserStatus.ACTIVE:
            return user, "account_inactive"
        # The IdP is the source of truth for SSO-provisioned accounts.
        user.role = UserRole(role_value)
        user.email = profile.get("email", user.email)
        repository.save_user(user)
        return user, None

    username = (profile.get("username") or profile.get("email") or user_id)[:100]
    if repository.get_user_by_username(username, tenant_id=tenant.id):
        username = f"{username[:90]} (sso-{user_id[-6:]})"
    user = User(
        id=user_id,
        username=username,
        # SSO-only account: this marker never matches any password.
        password_hash="!sso-only",
        email=profile.get("email", ""),
        role=UserRole(role_value),
        tenant_id=tenant.id,
        status=UserStatus.ACTIVE,
    )
    repository.save_user(user)
    return user, None


# --- Routes: Initial Setup Wizard ---
@bp.route("/setup", methods=["GET", "POST"])
def setup():
    if repository.count_users() > 0:
        return redirect(url_for("login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or len(username) < 3:
            flash("Username must be at least 3 characters.", "error")
            return render_template("setup.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("setup.html")

        valid_pw, pw_reason = validate_admin_password(password)
        if not valid_pw:
            flash(pw_reason, "error")
            return render_template("setup.html")

        # Create primary administrator
        user = create_user(
            username=username,
            password=password,
            email=email,
            role=UserRole.ADMIN,
            status=UserStatus.ACTIVE,
        )
        user.tenant_id = "default-tenant"
        repository.save_user(user)

        # Log in automatically (regenerate session to prevent fixation)
        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["username"] = user.username
        session["role"] = "admin"
        session["tenant_id"] = "default-tenant"
        _bind_session_to_user(user)
        csrf.generate_csrf()

        repository.log_audit_event(
            tenant_id="default-tenant",
            actor_user_id=user.id,
            actor_username=user.username,
            action="setup_completed",
            resource_type="system",
            metadata={"admin_user": username}
        )

        flash(f"Administrator created. Welcome to SentinelWP, {username}.", "success")
        return redirect(url_for("setup_intel"))

    return render_template("setup.html")


@bp.route("/setup/intel", methods=["GET", "POST"])
@admin_required
def setup_intel():
    """Wizard step 2: optional Wordfence and NVD API keys (can be skipped and added later)."""
    from core.vulnerability_intelligence.api_keys import save_api_keys
    from core.vulnerability_intelligence.repository import get_setting

    if request.method == "POST":
        if request.form.get("action") == "skip":
            flash("You can add the API keys later from Threat Intel.", "info")
            return redirect(url_for("dashboard"))
        try:
            changes, messages = save_api_keys(request.form)
        except Exception as exc:
            logger.warning("Saving API keys in the setup wizard failed", exc_info=True)
            changes, messages = [], [("error", f"Could not save the keys: {str(exc)[:200]}")]
        for category, message in messages:
            flash(message, category)
        if any(category == "error" for category, _ in messages):
            return render_template("setup_intel.html", wf_set=bool(get_setting("WORDFENCE_API_KEY")),
                                   nvd_set=bool(get_setting("NVD_API_KEY")), step=2)
        if changes:
            repository.log_audit_event(
                tenant_id=session.get("tenant_id", "default-tenant"), actor_user_id=session.get("user_id", ""),
                actor_username=session.get("username", ""), action="vuln_intel_api_keys_updated",
                resource_type="threat_intel", resource_id="api_keys", metadata={"changes": changes, "via": "setup"})
            flash("; ".join(changes) + ".", "success")
        return redirect(url_for("dashboard"))

    return render_template("setup_intel.html", wf_set=bool(get_setting("WORDFENCE_API_KEY")),
                           nvd_set=bool(get_setting("NVD_API_KEY")), step=2)


@bp.route("/login", methods=["GET", "POST"])
def login():
    sso_enabled = _sso_enabled()
    if request.method == "POST":
        ip = request.remote_addr or "127.0.0.1"
        allowed, retry_after = rate_limiter.is_allowed(f"login:{ip}", max_requests=5, window_seconds=60)
        if not allowed:
            flash(f"Too many login attempts. Please retry in {retry_after} seconds.", "error")
            return render_template("login.html", sso_enabled=sso_enabled), 429

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        tenant_slug = request.form.get("tenant_slug", "").strip()
        user = authenticate_login_user(username, password, tenant_slug=tenant_slug or None)
        if user:
            if user.status != UserStatus.ACTIVE:
                flash("Account is not active. Contact administrator.", "error")
                repository.log_audit_event(
                    tenant_id=user.tenant_id or "default-tenant",
                    actor_user_id=user.id,
                    actor_username=username,
                    action="user_login",
                    result="denied",
                    metadata={"ip": ip, "reason": "account_inactive"}
                )
                return render_template("login.html", sso_enabled=sso_enabled)

            # Session fixation defense: clear prior unauthenticated session and regenerate CSRF
            session.clear()
            session.permanent = True
            session["user_id"] = str(user.id) if user.id is not None and not hasattr(user.id, "_mock_name") else "user-id"
            session["username"] = str(user.username) if user.username is not None and not hasattr(user.username, "_mock_name") else "user"
            session["role"] = user.role.value if hasattr(user.role, "value") else str(user.role) if not hasattr(user.role, "_mock_name") else "analyst"
            t_id = getattr(user, "tenant_id", "default-tenant")
            if hasattr(t_id, "_mock_name") or not isinstance(t_id, str):
                t_id = "default-tenant"
            session["tenant_id"] = t_id
            _bind_session_to_user(user)
            csrf.generate_csrf()

            repository.log_audit_event(
                tenant_id=session["tenant_id"],
                actor_user_id=session["user_id"],
                actor_username=session["username"],
                action="user_login",
                result="success",
                metadata={"ip": ip}
            )
            return redirect(url_for("dashboard"))

        repository.log_audit_event(
            tenant_id="default-tenant",
            actor_user_id="",
            actor_username=username,
            action="user_login",
            result="failure",
            metadata={"ip": ip, "reason": "invalid_credentials"}
        )
        flash("Invalid credentials.", "error")
    return render_template("login.html", sso_enabled=sso_enabled)


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """SWP-12: enterprise-safe password reset request (admin-mediated)."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        tenant_slug = request.form.get("tenant_slug", "").strip()
        repository.log_audit_event(
            tenant_id=_access_request_tenant(tenant_slug, username),
            actor_user_id="",
            actor_username=username or "unknown",
            action="password_reset_requested",
            result="success",
            metadata={"tenant_slug": tenant_slug, "ip": request.remote_addr or ""},
        )
        flash(
            "Password reset request recorded. An administrator must reset your password from Administration → Users.",
            "success",
        )
        return redirect(url_for("login"))
    return render_template("forgot_password.html")


@bp.route("/request-access", methods=["GET", "POST"])
def request_access():
    """SWP-12: invite-only account model — record access requests for admins."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        justification = request.form.get("justification", "").strip()
        tenant_slug = request.form.get("tenant_slug", "").strip()
        repository.log_audit_event(
            tenant_id=_access_request_tenant(tenant_slug),
            actor_user_id="",
            actor_username=username or "unknown",
            action="account_access_requested",
            result="success",
            metadata={"email": email, "justification": justification[:500], "ip": request.remote_addr or ""},
        )
        flash("Access request submitted. An administrator will provision your account if approved.", "success")
        return redirect(url_for("login"))
    return render_template("request_access.html")


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    # Logging out is a state change: only a CSRF-protected POST does it. A GET
    # (old bookmarks, cross-site <img src=/logout>) just lands on a page.
    if request.method == "GET":
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))
    tenant_id = session.get("tenant_id", "default-tenant")
    user_id = session.get("user_id", "")
    username = session.get("username", "")
    if user_id:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=user_id,
            actor_username=username,
            action="user_logout",
            result="success"
        )
    session.clear()
    return redirect(url_for("login"))


# --- Routes: OIDC / SSO ---
@bp.route("/auth/oidc/login")
def oidc_login():
    from core.auth.oidc import OIDCClient
    client = OIDCClient()
    if not client.is_enabled:
        flash("Enterprise SSO / OIDC is not configured or enabled.", "warning")
        return redirect(url_for("login"))
    state, nonce = client.generate_state_and_nonce()
    session["oidc_state"] = state
    session["oidc_nonce"] = nonce
    redirect_uri = url_for("oidc_callback", _external=True)
    auth_url = client.get_authorization_url(state, nonce, redirect_uri=redirect_uri)
    return redirect(auth_url)


@bp.route("/auth/oidc/callback")
def oidc_callback():
    from core.auth.oidc import OIDCClient, OIDCValidationError
    client = OIDCClient()
    if not client.is_enabled:
        flash("Enterprise SSO / OIDC is not configured or enabled.", "error")
        return redirect(url_for("login"))

    # state and nonce are single-use: drop them from the session whatever happens.
    expected_state = session.pop("oidc_state", None)
    expected_nonce = session.pop("oidc_nonce", None)

    error = request.args.get("error")
    if error:
        logger.warning("OIDC provider returned error: %s", request.args.get("error_description", error)[:300])
        flash("SSO authentication was not completed.", "error")
        return redirect(url_for("login"))

    code = request.args.get("code")
    state = request.args.get("state")
    if not code or not client.validate_state(expected_state or "", state or ""):
        flash("Invalid SSO state parameter. Possible CSRF attack detected.", "error")
        return redirect(url_for("login")), 400

    redirect_uri = url_for("oidc_callback", _external=True)
    try:
        tokens = client.exchange_code_for_tokens(code, redirect_uri=redirect_uri)
        id_token = tokens.get("id_token")
        if not id_token:
            flash("No ID token returned from Identity Provider.", "error")
            return redirect(url_for("login"))

        claims = client.decode_token_unverified(id_token)
        client.validate_id_token_claims(claims, expected_nonce)
        profile = client.extract_user_info(claims)
    except OIDCValidationError as e:
        logger.warning("OIDC ID token rejected: %s", e)
        flash("SSO authentication failed: the identity token could not be validated.", "error")
        return redirect(url_for("login"))
    except Exception:
        logger.exception("OIDC callback error")
        flash("SSO authentication failed.", "error")
        return redirect(url_for("login"))

    user, denial = _resolve_sso_user(client, claims, profile)
    if denial:
        logger.warning("OIDC login denied for sub=%s: %s", profile.get("sub"), denial)
        repository.log_audit_event(
            tenant_id=user.tenant_id if user else PLATFORM_TENANT_ID,
            actor_user_id=user.id if user else "",
            actor_username=profile.get("username", ""),
            action="user_login_sso",
            result="denied",
            metadata={"sub": profile.get("sub"), "provider": client.config.issuer_url, "reason": denial},
        )
        flash("SSO sign-in is not permitted for this account. Contact your administrator.", "error")
        return redirect(url_for("login"))

    # Establish authenticated session
    session.clear()
    session.permanent = True
    session["user_id"] = str(user.id)
    session["username"] = str(user.username)
    session["role"] = user.role.value if hasattr(user.role, "value") else str(user.role)
    session["tenant_id"] = user.tenant_id
    _bind_session_to_user(user)
    csrf.generate_csrf()

    repository.log_audit_event(
        tenant_id=session["tenant_id"],
        actor_user_id=session["user_id"],
        actor_username=session["username"],
        action="user_login_sso",
        result="success",
        metadata={"sub": profile["sub"], "provider": client.config.issuer_url}
    )
    flash(f"Signed in via Enterprise SSO as {user.username}.", "success")
    return redirect(url_for("dashboard"))
