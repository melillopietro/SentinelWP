"""
SIEM Exporter and SOAR Action Adapters with Outbox Transaction Pattern for SentinelWP.

Guarantees:
- Formats: JSON over HTTPS, Syslog, CEF (Common Event Format), Generic Webhook.
- Security: Sanitized payloads only. No tokens, passwords, raw cookies, or sensitive evidence.
- Idempotency: Uses unique event_key (`{tenant_id}:{event_type}:{entity_id}:{version/timestamp}`).
- Delivery Outbox pattern: Transactions stage events into IntegrationOutbox; background worker dispatches.
- SOAR Action abstractions: create_ticket, send_notification, trigger_external_workflow.
"""
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Optional

from core.models import IntegrationOutbox, OutboxStatus
from core import repository
from core.evidence.store import sanitize_payload

logger = logging.getLogger("sentinelwp.integrations.siem")


def _cef_escape_header(value: str) -> str:
    """Escapes a CEF header field value (pipe-delimited fields)."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|")


def _cef_escape_extension(value: str) -> str:
    """
    Escapes a CEF extension field value per the ArcSight CEF specification.
    Reserved characters in extension values: backslash and equals sign.
    Newlines must also be escaped to prevent log injection.
    """
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r\n", "\\n")
        .replace("\r", "\\n")
        .replace("\n", "\\n")
    )


def format_cef_event(
    event_type: str,
    severity: str,
    extension_data: dict,
    device_vendor: str = "SentinelWP",
    device_product: str = "EnterpriseExposurePlatform",
    device_version: str = "2.0"
) -> str:
    """
    Formats an event as a standard Common Event Format (CEF) string.
    Header fields and extension values are escaped per the ArcSight CEF specification.
    """
    sev_map = {"critical": "10", "high": "7", "medium": "5", "low": "3", "info": "1"}
    cef_sev = sev_map.get(severity.lower(), "1")

    safe_vendor = _cef_escape_header(device_vendor)
    safe_product = _cef_escape_header(device_product)
    safe_version = _cef_escape_header(device_version)
    safe_event_type = _cef_escape_header(event_type)

    ext_parts = [
        f"{k}={_cef_escape_extension(v)}"
        for k, v in extension_data.items()
        if v is not None
    ]
    ext_str = " ".join(ext_parts)
    return (
        f"CEF:0|{safe_vendor}|{safe_product}|{safe_version}"
        f"|{safe_event_type}|{safe_event_type}|{cef_sev}|{ext_str}"
    )


class SIEMExporter:
    """
    Formats, validates, and dispatches sanitized enterprise security events to SIEM/SOAR platforms.
    """

    def __init__(self, tenant_id: str = "default-tenant"):
        self.tenant_id = tenant_id

    def stage_event(
        self,
        event_type: str,
        entity_id: str,
        payload: dict,
        destination: str = "siem",
        event_key_suffix: Optional[str] = None
    ) -> IntegrationOutbox:
        """
        Stages an event into the IntegrationOutbox using an idempotent event_key.
        Payload is strictly sanitized to strip credentials or leaked secrets.
        """
        suffix = event_key_suffix or datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        event_key = f"{self.tenant_id}:{event_type}:{entity_id}:{suffix}"

        # Sanitize payload
        sanitized_json = sanitize_payload(json.dumps(payload, sort_keys=True))
        sanitized_dict = json.loads(sanitized_json)

        payload_hash = hashlib.sha256(sanitized_json.encode("utf-8")).hexdigest()
        now_iso = datetime.now(timezone.utc).isoformat()

        outbox_entry = IntegrationOutbox(
            tenant_id=self.tenant_id,
            event_type=event_type,
            event_key=event_key,
            destination=destination,
            payload_hash=payload_hash,
            payload_json=sanitized_dict,
            status=OutboxStatus.PENDING.value,
            attempt=1,
            created_at=now_iso
        )
        repository.save_outbox_event(outbox_entry)
        return outbox_entry

