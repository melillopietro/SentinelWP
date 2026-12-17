"""Operational endpoints: liveness, readiness, Prometheus metrics and update
check."""
import logging
import os
import hmac
from flask import request, jsonify, abort, Response
from config import SCAN_EXECUTION_BACKEND, REDIS_URL, is_postgres_configured
from core.version import __version__
from core.db.session import verify_operational_persistence_guard
from core import repository
from core.models import ScanJobStatus
from core.authorization import login_required
from core.lifecycle import FindingStatus, SLAStatus
from core.update_checker import check_for_updates
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("ops", __name__)


def _metrics_access_allowed() -> bool:
    """/metrics is unauthenticated for Prometheus, so restrict who can read it.

    - WSA_METRICS_TOKEN set: require "Authorization: Bearer <token>";
    - otherwise: loopback and private-network callers only (a scraper in the
      same cluster), unless WSA_METRICS_PUBLIC=true.
    """
    token = os.getenv("WSA_METRICS_TOKEN", "")
    if token:
        supplied = request.headers.get("Authorization", "")
        return hmac.compare_digest(supplied, f"Bearer {token}")
    if os.getenv("WSA_METRICS_PUBLIC", "").lower() in ("1", "true", "yes"):
        return True
    import ipaddress
    try:
        addr = ipaddress.ip_address((request.remote_addr or "").split("%")[0])
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private


@bp.route("/api/check-update")
@login_required
def api_check_update():
    """API endpoint to query GitHub repository update status."""
    force = request.args.get("force", "false").lower() in ("true", "1")
    return jsonify(check_for_updates(force=force))


# --- Health, Readiness & Observability Endpoints ---
@bp.route("/health")
def health():
    """Liveness probe: verifies web process is running."""
    return jsonify({
        "status": "ok",
        "app": "SentinelWP",
        "version": __version__,
        "backend": SCAN_EXECUTION_BACKEND,
    }), 200


@bp.route("/ready")
def ready():
    """Readiness probe: verifies database and broker connectivity."""
    checks = {}
    is_ready = True

    # Database check
    try:
        if is_postgres_configured():
            verify_operational_persistence_guard()
            checks["database"] = "connected"
            checks["storage_backend"] = "postgresql"
        else:
            # The request hook skips schema setup for probes, so on a fresh
            # SQLite file /ready would stay 503 until some other request
            # arrived (an orchestrator waiting for readiness never sends one).
            # init_db() is idempotent and returns at once once it has run.
            repository.init_db()
            t = repository.get_tenant_by_id("default-tenant")
            checks["database"] = "connected" if t else "initialized"
            checks["storage_backend"] = "sqlite"
    except Exception as e:
        logger.warning(f"Readiness probe database error: {e}")
        checks["database"] = "error: connection_failed"
        is_ready = False

    # Redis / Celery broker check
    if SCAN_EXECUTION_BACKEND == "celery":
        try:
            import redis
            r = redis.from_url(REDIS_URL, socket_timeout=2)
            r.ping()
            checks["redis"] = "connected"
        except Exception as e:
            logger.warning(f"Readiness probe redis error: {e}")
            checks["redis"] = "error: connection_failed"
            is_ready = False
    else:
        checks["broker"] = "local_standalone_mode"

    status_code = 200 if is_ready else 503
    return jsonify({
        "status": "ready" if is_ready else "not_ready",
        "checks": checks,
    }), status_code


@bp.route("/metrics")
def metrics():
    """Prometheus compatible metrics endpoint."""
    if not _metrics_access_allowed():
        abort(404)
    tenant_id = "default-tenant"
    queued_jobs = len(repository.list_scan_jobs(tenant_id, status=ScanJobStatus.QUEUED.value))
    running_jobs = len(repository.list_scan_jobs(tenant_id, status=ScanJobStatus.RUNNING.value))
    failed_jobs = len(repository.list_scan_jobs(tenant_id, status=ScanJobStatus.FAILED.value))
    queue_metrics = repository.get_queue_depth_metrics()

    # Freshness
    wf_fresh = repository.evaluate_intel_freshness("wordfence")
    kev_fresh = repository.evaluate_intel_freshness("cisa_kev")

    # Exposure & SLA Metrics
    # SQL GROUP BY instead of loading findings into memory (exact at any volume).
    open_only = {"exclude_statuses": (
        FindingStatus.REMEDIATED.value, FindingStatus.VERIFIED.value,
        FindingStatus.CLOSED.value, FindingStatus.FALSE_POSITIVE.value,
    )}
    open_count = sum(repository.count_findings_by(tenant_id, "status", open_only).values())
    open_p1 = repository.count_findings_by(tenant_id, "priority_band", open_only).get("P1", 0)
    sla_breaches = repository.count_findings_by(tenant_id, "sla_status", open_only).get(SLAStatus.BREACHED.value, 0)
    risk_accepted = repository.count_findings_by(tenant_id, "status").get(FindingStatus.RISK_ACCEPTED.value, 0)

    lines = [
        "# HELP sentinel_scan_jobs_queued Number of scan jobs currently queued",
        "# TYPE sentinel_scan_jobs_queued gauge",
        f"sentinel_scan_jobs_queued {queued_jobs}",
        "",
        "# HELP scan_queue_depth Number of scan jobs waiting in queue",
        "# TYPE scan_queue_depth gauge",
        f"scan_queue_depth {queue_metrics['scan_queue_depth']}",
        "",
        "# HELP intel_queue_depth Number of intelligence tasks active",
        "# TYPE intel_queue_depth gauge",
        f"intel_queue_depth {queue_metrics['intel_queue_depth']}",
        "",
        "# HELP integration_queue_depth Number of integration outbox events pending",
        "# TYPE integration_queue_depth gauge",
        f"integration_queue_depth {queue_metrics['integration_queue_depth']}",
        "",
        "# HELP oldest_queued_job_seconds Age of oldest queued scan job in seconds",
        "# TYPE oldest_queued_job_seconds gauge",
        f"oldest_queued_job_seconds {queue_metrics['oldest_queued_job_seconds']}",
        "",
        "# HELP sentinel_scan_jobs_running Number of scan jobs currently running",
        "# TYPE sentinel_scan_jobs_running gauge",
        f"sentinel_scan_jobs_running {running_jobs}",
        "",
        "# HELP sentinel_scan_jobs_failed_total Total number of failed scan jobs",
        "# TYPE sentinel_scan_jobs_failed_total counter",
        f"sentinel_scan_jobs_failed_total {failed_jobs}",
        "",
        "# HELP sentinel_intel_freshness_seconds Age of intelligence data in seconds",
        "# TYPE sentinel_intel_freshness_seconds gauge",
        f'sentinel_intel_freshness_seconds{{source="wordfence"}} {int(wf_fresh.get("age_hours", 0) or 0) * 3600}',
        f'sentinel_intel_freshness_seconds{{source="cisa_kev"}} {int(kev_fresh.get("age_hours", 0) or 0) * 3600}',
        "",
        "# HELP sentinel_findings_open Number of open vulnerabilities",
        "# TYPE sentinel_findings_open gauge",
        f'sentinel_findings_open{{tenant="{tenant_id}"}} {open_count}',
        "",
        "# HELP sentinel_findings_p1 Number of P1 critical vulnerabilities",
        "# TYPE sentinel_findings_p1 gauge",
        f'sentinel_findings_p1{{tenant="{tenant_id}"}} {open_p1}',
        "",
        "# HELP sentinel_sla_breaches_total Number of breached SLAs",
        "# TYPE sentinel_sla_breaches_total gauge",
        f'sentinel_sla_breaches_total{{tenant="{tenant_id}"}} {sla_breaches}',
        "",
        "# HELP sentinel_risk_accepted_total Number of risk accepted findings",
        "# TYPE sentinel_risk_accepted_total gauge",
        f'sentinel_risk_accepted_total{{tenant="{tenant_id}"}} {risk_accepted}',
    ]
    return Response("\n".join(lines) + "\n", mimetype="text/plain")
