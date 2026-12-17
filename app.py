"""
SentinelWP - Flask Application
Modern dark-theme web UI for WordPress Security Assessment & Posture Management
Enterprise Multi-Tenant Edition
"""
import os
import hmac
import sys
import logging
from datetime import timedelta
import uuid
from flask import Flask, request, redirect, url_for, session, jsonify, g, Response
from markupsafe import escape

from core.logging_config import configure_logging
configure_logging(service_name="sentinelwp-web")
logger = logging.getLogger("sentinelwp.app")

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import (  # noqa: E402
    SECRET_KEY, SESSION_EXPIRY_HOURS,
    SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, SESSION_COOKIE_SAMESITE,
    SCAN_EXECUTION_BACKEND, ENVIRONMENT,
    is_postgres_configured, validate_production_config,
)
from core.version import __version__, RELEASE_CODENAME  # noqa: E402

# Production refuses to start with SQLite, the local backend or no broker.
if ENVIRONMENT in ("production", "prod"):
    validate_production_config(enforce=True)
from core.db.session import verify_operational_persistence_guard  # noqa: E402
from core import repository  # noqa: E402
from routes.common import (  # noqa: E402
    _bind_session_to_user,
    _credential_marker,
    confidence_label,
    humanize,
)
from core.models import UserStatus  # noqa: E402
from core.authorization import session_is_platform_admin  # noqa: E402
from core.lifecycle import FALSE_POSITIVE_MIN_JUSTIFICATION  # noqa: E402
from core.scheduler import start_scheduler  # noqa: E402
from core.csrf import csrf  # noqa: E402
from core.presentation import category_label, platform_label  # noqa: E402

# Routes live in the routes/ blueprints (registered at the bottom of this
# module); this module only builds the Flask app, its middleware and hooks.

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.permanent_session_lifetime = timedelta(hours=SESSION_EXPIRY_HOURS)
app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE
app.config["SESSION_COOKIE_HTTPONLY"] = SESSION_COOKIE_HTTPONLY
app.config["SESSION_COOKIE_SAMESITE"] = SESSION_COOKIE_SAMESITE
csrf.init_app(app)

# Werkzeug ProxyFix for trusted reverse proxy ingress (Nginx gateway)
_behind_proxy = os.getenv("WSA_BEHIND_PROXY", "false").lower() in ("true", "1", "yes") or ENVIRONMENT in ("production", "prod")
if _behind_proxy:
    from werkzeug.middleware.proxy_fix import ProxyFix
    _x_for = int(os.getenv("WSA_PROXY_X_FOR", "1"))
    _x_proto = int(os.getenv("WSA_PROXY_X_PROTO", "1"))
    _x_host = int(os.getenv("WSA_PROXY_X_HOST", "1"))
    _x_port = int(os.getenv("WSA_PROXY_X_PORT", "1"))
    _x_prefix = int(os.getenv("WSA_PROXY_X_PREFIX", "0"))
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=_x_for,
        x_proto=_x_proto,
        x_host=_x_host,
        x_port=_x_port,
        x_prefix=_x_prefix,
    )
    logger.info(f"Mounted Werkzeug ProxyFix (x_for={_x_for}, x_proto={_x_proto}, x_host={_x_host})")


@app.template_filter("fmt_dt")
def fmt_dt(value, seconds=False):
    """Render an ISO timestamp as 'YYYY-MM-DD HH:MM' (or with seconds)."""
    if not value:
        return ""
    text = str(value).replace("T", " ")
    return text[:19] if seconds else text[:16]


@app.template_filter("pct")
def pct(value):
    """Clamp a percentage to an int in 0..100 for the w-pct-N width classes."""
    try:
        number = float(value or 0)
    except (TypeError, ValueError):
        return 0
    if number != number:  # NaN
        return 0
    return max(0, min(100, int(round(number))))


@app.template_filter("grade_badge")
def grade_badge(grade):
    """Badge class for a scan grade. "N/A" (target unreachable, no grade)
    gets a neutral badge, never the colour of a good or bad grade."""
    g = str(grade or "").strip().upper()
    if not g or g == "N/A":
        return "badge-na"
    if g.startswith("A"):
        return "badge-success"
    if g.startswith("B"):
        return "badge-low"
    if g.startswith("C"):
        return "badge-medium"
    if g.startswith("D"):
        return "badge-high"
    return "badge-critical"


app.add_template_filter(humanize, "humanize")
app.add_template_filter(confidence_label, "confidence")
app.add_template_filter(category_label, "category_label")
app.add_template_filter(platform_label, "platform_label")


@app.context_processor
def inject_workspace_context():
    tenant_id = session.get("tenant_id", "default-tenant")
    tenant = repository.get_tenant_by_id(tenant_id)
    return {
        "current_tenant": tenant,
        "current_tenant_id": tenant_id,
        "current_user_role": session.get("role", "viewer"),
        "is_platform_admin": session_is_platform_admin(),
        "app_version": __version__,
        "release_codename": RELEASE_CODENAME,
        "fp_min_justification": FALSE_POSITIVE_MIN_JUSTIFICATION,
    }


_startup_sync_done = False
_db_initialized = False

# --- Init & Middleware ---
@app.before_request
def ensure_db_and_scheduler():
    global _startup_sync_done, _db_initialized
    # Correlation ID (X-Request-ID)
    g.request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    g.tenant_id = session.get("tenant_id")
    g.user_id = session.get("user_id")

    if request.path in ("/health", "/ready", "/metrics") or request.path.startswith("/static/"):
        return

    if not _db_initialized:
        if is_postgres_configured():
            verify_operational_persistence_guard()
            _db_initialized = True
        else:
            try:
                repository.init_db()
                _db_initialized = True
            except Exception as e:
                logger.warning(f"init_db deferred or in progress: {e}")

    # In enterprise production with Celery, scheduler & intel sync run via Celery Beat & worker queues
    if SCAN_EXECUTION_BACKEND == "local" and not app.config.get("TESTING"):
        try:
            start_scheduler()
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

        if not _startup_sync_done:
            _startup_sync_done = True
            try:
                from config import VULN_INTEL_ENABLED
                if VULN_INTEL_ENABLED:
                    from core.vulnerability_intelligence.service import should_sync, sync_all
                    if should_sync():
                        import threading
                        threading.Thread(target=sync_all, daemon=True).start()
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    # Redirect to initial setup wizard if no users exist in database
    if repository.count_users() == 0:
        if request.endpoint not in ("setup", "static", "health", "ready", "metrics", "app_favicon"):
            return redirect(url_for("setup"))

    return _revalidate_session()


def _revalidate_session():
    """
    Sessions are signed client-side cookies, so their content must be checked
    against the database on every request: a deleted, disabled or moved user,
    or one whose password changed, loses the session immediately, and the role
    always comes from the database rather than from the cookie.
    """
    user_id = session.get("user_id")
    if not user_id:
        return None
    tenant_id = session.get("tenant_id")
    user = repository.get_user_by_id(user_id, tenant_id=tenant_id) if tenant_id else None
    marker = session.get("cred_marker")
    valid = (
        user is not None
        and user.status == UserStatus.ACTIVE
        and (marker is None or hmac.compare_digest(str(marker), _credential_marker(user)))
    )
    if not valid:
        session.clear()
        g.tenant_id = None
        g.user_id = None
        if request.path.startswith("/api/"):
            return jsonify({"error": "Unauthorized", "detail": "Session is no longer valid"}), 401
        return redirect(url_for("login"))

    session["role"] = user.role.value if hasattr(user.role, "value") else str(user.role)
    if marker is None:
        # Sessions issued before credential binding existed: bind them now.
        _bind_session_to_user(user)
    return None


@app.after_request
def follow_redirects_on_error(response):
    """
    Page routes report a rejected form with flash() + redirect(...) and an
    error status (400/403/409). Browsers only follow Location on 3xx, so the
    user was left on Werkzeug's bare "Redirecting..." page. Keep the status
    (clients and tests rely on it) but serve a page that sends the browser on
    to the target, where the flash message explains the error.
    """
    location = response.headers.get("Location")
    if response.status_code >= 400 and location and not request.path.startswith("/api/"):
        target = escape(location)
        response.set_data(
            "<!doctype html><html lang=en><meta charset=utf-8>"
            f'<meta http-equiv="refresh" content="0;url={target}"><title>SentinelWP</title>'
            f'<p>Continue to <a href="{target}">{target}</a>.</p></html>'
        )
        response.mimetype = "text/html"
    return response


# Scripts and styles are first-party static files only (static/js, static/css,
# static/vendor): no inline <script>, no inline event handlers, no <style>
# blocks or style="" attributes, no third-party CDN. Scripts may still set
# element.style through the CSSOM, which style-src does not restrict.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; "
    "form-action 'self'; style-src 'self'; "
    "img-src 'self' data: https:; font-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none';"
)


@app.after_request
def attach_correlation_id(response):
    if hasattr(g, "request_id"):
        response.headers["X-Request-ID"] = g.request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")  # same as CSP frame-ancestors 'none'
    response.headers.setdefault(
        "Content-Security-Policy",
        CONTENT_SECURITY_POLICY
    )
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), camera=(), microphone=(), payment=()"
    )
    # HSTS only when connection is actually TLS (direct or via reverse proxy)
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
    return response


from core.brand import FAVICON_SVG as _APP_FAVICON_SVG, brand_logo  # noqa: E402

app.jinja_env.globals["brand_logo"] = brand_logo


@app.route("/favicon.ico")
def app_favicon():
    resp = Response(_APP_FAVICON_SVG, mimetype="image/svg+xml")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


# Route groups split out of this module (URLs and endpoint names unchanged).
from routes import register_blueprints  # noqa: E402

register_blueprints(app)


if __name__ == "__main__":
    import argparse
    import socket

    def is_port_in_use(port_num: int, host_str: str = "0.0.0.0") -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host_str, port_num))
                return False
            except OSError:
                return True

    def find_free_port(start_port: int = 8080, host_str: str = "0.0.0.0", max_tries: int = 100) -> int:
        for p in range(start_port, start_port + max_tries):
            if not is_port_in_use(p, host_str):
                return p
        return start_port

    parser = argparse.ArgumentParser(description="Run SentinelWP")
    parser.add_argument("--port", "-p", type=int, default=None, help="Port to run on")
    parser.add_argument("--host", "-H", type=str, default=os.getenv("HOST", os.getenv("WSA_HOST", "0.0.0.0")), help="Host to bind to")
    args, _ = parser.parse_known_args()

    env_port = os.getenv("PORT") or os.getenv("WSA_PORT")
    if args.port:
        target_port = args.port
    elif env_port:
        target_port = int(env_port)
    else:
        target_port = 8080

    if is_port_in_use(target_port, args.host):
        free_port = find_free_port(target_port + 1, args.host)
        print(f" * Port {target_port} is already in use. Auto-selected available port {free_port}.")
        target_port = free_port

    print(f" * Starting SentinelWP on http://{args.host}:{target_port}")
    app.run(host=args.host, port=target_port, debug=False)
