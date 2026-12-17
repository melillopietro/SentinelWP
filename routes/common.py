"""Helpers shared by app.py and the route blueprints (no Flask app import)."""
import hashlib
import logging
from flask import session
from core import repository
from core.lifecycle import FindingStatus

logger = logging.getLogger("sentinelwp.app")


def _credential_marker(user) -> str:
    """Short fingerprint of the stored password hash: changes on every password change."""
    password_hash = user.password_hash if isinstance(user.password_hash, str) else ""
    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()[:24]


def _bind_session_to_user(user) -> None:
    session["cred_marker"] = _credential_marker(user)


def _audit_ticketing(tenant_id: str, action: str, resource_type: str, resource_id: str,
                     result: str = "success", **metadata) -> None:
    try:
        repository.log_audit_event(
            tenant_id=tenant_id,
            actor_user_id=session.get("user_id", ""),
            actor_username=session.get("username", ""),
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            result=result,
            metadata=metadata,
        )
    except Exception as exc:
        logger.warning("Could not record %s audit event: %s", action, exc)


def _business_unit_code_taken(tenant_id: str, code: str) -> bool:
    """Codes are unique per tenant; saving a duplicate used to silently
    replace (delete) the existing unit."""
    return any((b.code or "").upper() == code for b in repository.list_business_units(tenant_id))


# Statuses that may only be reached through their governance workflow
# (risk acceptance: request + approval by a different admin), never directly.
WORKFLOW_ONLY_FINDING_STATUSES = {FindingStatus.RISK_ACCEPTED.value}


def _is_workflow_only_status(status: str) -> bool:
    return str(status or "").strip().upper() in WORKFLOW_ONLY_FINDING_STATUSES


def _serialize_finding_for_api(f, include_raw: bool = True) -> dict:
    sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
    payload = {
        "id": f.id,
        "title": f.title,
        "description": f.description,
        "severity": sev,
        "category": getattr(f, "category", None),
        "confidence": getattr(f, "confidence", None),
        "remediation": getattr(f, "remediation", None),
        "reference": getattr(f, "reference", None),
        "cve_id": getattr(f, "cve_id", None),
        "status": getattr(f, "status", None),
        "priority_band": getattr(f, "priority_band", None),
        "priority_score": getattr(f, "priority_score", None),
        "asset_id": getattr(f, "asset_id", None),
        "scan_id": getattr(f, "scan_id", None),
        "created_at": getattr(f, "created_at", None),
    }
    if include_raw:
        raw = f.raw_data if isinstance(getattr(f, "raw_data", None), dict) else (f.raw_data or {})
        payload["raw_data"] = raw
        # Convenience for user-enumeration consumers
        if isinstance(raw, dict) and raw.get("usernames"):
            payload["usernames"] = raw.get("usernames")
    return payload


def _serialize_scan_for_api(scan, findings=None) -> dict:
    status = scan.status.value if hasattr(scan.status, "value") else str(scan.status)
    out = {
        "scan_id": scan.id,
        "target_url": scan.target_url,
        "scan_mode": scan.scan_mode,
        "status": status,
        "score": getattr(scan, "score", None),
        "grade": getattr(scan, "grade", None),
        "is_wordpress": getattr(scan, "is_wordpress", None),
        "wp_version": getattr(scan, "wp_version", None),
        "asset_id": getattr(scan, "asset_id", None),
        "tenant_id": getattr(scan, "tenant_id", None),
        "created_at": getattr(scan, "created_at", None),
        "completed_at": getattr(scan, "completed_at", None),
        "initiated_by": getattr(scan, "initiated_by", None),
    }
    if status == "completed":
        # complete / partial / unreachable (grade "N/A", score null): see core/scan_coverage.py
        from core.scan_coverage import scan_coverage
        out["coverage"] = scan_coverage(scan, findings)["state"]
    if findings is not None:
        out["findings_count"] = len(findings)
        out["findings"] = [_serialize_finding_for_api(f) for f in findings]
    return out


def _tenant_user_names(tenant_id: str) -> dict:
    """Map user id -> username for the tenant, so pages show names, not ids."""
    try:
        return {u.id: u.username for u in repository.list_users(tenant_id=tenant_id) if u.username}
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
        return {}


# Words that keep their own casing when an identifier is humanized.
_HUMANIZE_KEEP = {"sla": "SLA", "kev": "KEV", "cve": "CVE", "wp": "WP", "xss": "XSS", "sqli": "SQLi",
                  "ssl": "SSL", "tls": "TLS", "http": "HTTP", "https": "HTTPS", "api": "API",
                  "csrf": "CSRF", "cors": "CORS", "dns": "DNS", "id": "ID", "p1": "P1", "p2": "P2",
                  "p3": "P3", "p4": "P4", "rest": "REST", "xmlrpc": "XML-RPC", "php": "PHP"}


def humanize(value, default="-"):
    """'ON_TRACK' -> 'On Track', 'outdated_plugin' -> 'Outdated Plugin'."""
    if value is None:
        return default
    raw = getattr(value, "value", value)
    text = str(raw).strip()
    if not text:
        return default
    words = text.replace("-", "_").replace(" ", "_").split("_")
    return " ".join(_HUMANIZE_KEEP.get(w.lower(), w.capitalize()) for w in words if w)


def confidence_label(value):
    """Format a 0..1 (or 0..100) confidence score as '95% · HIGH'."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "-"
    if score > 1:
        score = score / 100.0
    score = max(0.0, min(1.0, score))
    band = "HIGH" if score >= 0.8 else "MED" if score >= 0.5 else "LOW"
    return f"{round(score * 100)}% · {band}"
