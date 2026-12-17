"""
Ticketing service: configuration, ticket creation and status sync for the
Jira and ServiceNow integrations. Routes and Celery tasks call this module;
the adapters in jira.py / servicenow.py do the HTTP work.
"""
from __future__ import annotations

import logging
from typing import Optional

from core.integrations.base import AUTH_TYPES, LIVE_TICKET_STATES, TICKET_LEGACY, BaseTicketingIntegration
from core.integrations.http import IntegrationError, normalize_base_url
from core.integrations.jira import PROJECT_KEY_RE, JiraIntegration
from core.integrations.secrets import encrypt_secret, is_encrypted
from core.integrations.servicenow import GROUP_NAME_RE, SYS_ID_RE, TABLE_RE, ServiceNowIntegration
from core.lifecycle import FindingStatus
from core.models import Finding, Integration, TicketReference

logger = logging.getLogger("sentinelwp.integrations.ticketing")

TICKETING_TYPES = {"jira": JiraIntegration, "servicenow": ServiceNowIntegration}
TYPE_LABELS = {"jira": "Jira", "servicenow": "ServiceNow"}

# Finding states after which a linked ticket may be closed automatically.
RESOLVED_FINDING_STATES = {
    FindingStatus.VERIFIED.value,
    FindingStatus.CLOSED.value,
    FindingStatus.FALSE_POSITIVE.value,
}


def get_adapter(integration: Integration, session=None) -> BaseTicketingIntegration:
    cls = TICKETING_TYPES.get((integration.type or "").lower())
    if cls is None:
        raise IntegrationError(f"Unsupported ticketing integration type: {integration.type}.")
    return cls(integration, session=session)


def has_credential(integration: Integration) -> bool:
    return is_encrypted(integration.secret_reference or "")


def list_ticketing_integrations(repository, tenant_id: str, enabled_only: bool = False) -> list[Integration]:
    items = [i for i in repository.list_integrations(tenant_id) if (i.type or "").lower() in TICKETING_TYPES]
    return [i for i in items if i.enabled] if enabled_only else items


def build_integration(form, *, tenant_id: str, existing: Optional[Integration] = None) -> Integration:
    """
    Validate submitted settings and return the integration to save. A blank
    credential keeps the stored one. Raises IntegrationError with a message
    suitable for the user.
    """
    itype = (existing.type if existing else (form.get("type") or "")).strip().lower()
    if itype not in TICKETING_TYPES:
        raise IntegrationError("Choose Jira or ServiceNow.")
    name = (form.get("name") or "").strip()[:120] or f"{TYPE_LABELS[itype]}"
    url = normalize_base_url(form.get("url") or "")
    auth_type = (form.get("auth_type") or "basic").strip().lower()
    if auth_type not in AUTH_TYPES:
        raise IntegrationError("Choose basic or bearer authentication.")
    username = (form.get("username") or "").strip()[:200]
    if auth_type == "basic" and not username:
        raise IntegrationError("A username is required for basic authentication.")

    cfg: dict = {"url": url, "auth_type": auth_type, "username": username if auth_type == "basic" else ""}
    if itype == "jira":
        project_key = (form.get("project_key") or "").strip().upper()
        if not PROJECT_KEY_RE.match(project_key):
            raise IntegrationError("Enter a valid Jira project key (e.g. SEC).")
        cfg["project_key"] = project_key
        cfg["issue_type"] = (form.get("issue_type") or "Bug").strip()[:60] or "Bug"
        cfg["close_transition"] = (form.get("close_transition") or "").strip()[:60]
        cfg["close_resolution"] = (form.get("close_resolution") or "").strip()[:60]
    else:
        table = (form.get("table") or "incident").strip().lower()
        if not TABLE_RE.match(table):
            raise IntegrationError("Enter a valid ServiceNow table name (e.g. incident).")
        cfg["table"] = table
        group = (form.get("assignment_group") or "").strip()[:120]
        if group and not (SYS_ID_RE.match(group) or GROUP_NAME_RE.match(group)):
            raise IntegrationError("The assignment group may not contain ^ or =.")
        cfg["assignment_group"] = group
        cfg["close_code"] = (form.get("close_code") or "").strip()[:80]
    cfg["auto_close"] = form.get("auto_close") in ("1", "on", "true", "yes")

    secret = (form.get("secret") or "").strip()
    if existing and not secret:
        old = existing.config_reference or {}
        moved = (old.get("url") or old.get("instance_url") or "").rstrip("/") != url
        if moved or old.get("username", "") != cfg["username"] or (old.get("auth_type") or "basic") != auth_type:
            # Never send a stored credential to a new host or identity it was not entered for.
            raise IntegrationError("Enter the token again when changing the URL, username or authentication type.")

    integration = existing or Integration(tenant_id=tenant_id, type=itype)
    integration.name = name
    integration.enabled = form.get("enabled", "on" if existing is None else "") in ("1", "on", "true", "yes")
    integration.config_reference = {**(existing.config_reference if existing else {}), **cfg}

    if secret:
        integration.secret_reference = encrypt_secret(integration.id, secret)
    elif not has_credential(integration):
        raise IntegrationError("Enter the API token or password.")
    return integration


def _target_for(repository, finding: Finding) -> str:
    try:
        if finding.asset_id:
            asset = repository.get_asset(finding.asset_id, tenant_id=finding.tenant_id)
            if asset and asset.canonical_url:
                return asset.canonical_url
        if finding.scan_id:
            scan = repository.get_scan(finding.scan_id, tenant_id=finding.tenant_id)
            if scan:
                return scan.target_url or ""
    except Exception:
        logger.debug("Could not resolve finding target", exc_info=True)
    return ""


def open_ticket_for(repository, integration: Integration, finding: Finding) -> Optional[TicketReference]:
    """Return the finding's live ticket on this integration, if any."""
    for ref in repository.get_ticket_references_for_finding(finding.id, tenant_id=finding.tenant_id):
        if ref.integration_id == integration.id and ref.status in LIVE_TICKET_STATES:
            return ref
    return None


def create_ticket(repository, integration: Integration, finding: Finding, session=None) -> TicketReference:
    if not integration.enabled:
        raise IntegrationError("This integration is disabled.")
    adapter = get_adapter(integration, session=session)
    ref = adapter.create_ticket(finding, target=_target_for(repository, finding))
    return repository.create_ticket_reference(ref)


def sync_ticket(repository, ref: TicketReference, integration: Integration,
                finding: Optional[Finding] = None, session=None) -> dict:
    """
    Refresh one ticket's status; when the integration has auto_close and the
    finding is resolved, close the ticket. The refreshed status is saved before
    the close is attempted, so a failing close does not lose it.
    """
    if ref.status == TICKET_LEGACY:
        raise IntegrationError(
            f"{ref.external_ticket_id} was created by the simulated integration of an earlier version "
            "and does not exist in the tracker."
        )
    adapter = get_adapter(integration, session=session)
    adapter.sync_ticket_status(ref)
    repository.update_ticket_reference(ref)
    closed = False
    auto_close = bool((integration.config_reference or {}).get("auto_close"))
    if auto_close and ref.status in LIVE_TICKET_STATES and finding and finding.status in RESOLVED_FINDING_STATES:
        adapter.close_ticket(ref, reason=f"SentinelWP: finding is {finding.status.replace('_', ' ').lower()}.")
        repository.update_ticket_reference(ref)
        closed = True
    return {"status": ref.status, "closed": closed}


def sync_tenant_tickets(repository, tenant_id: str, session=None) -> dict:
    """Sync every open or in-progress ticket on the tenant's enabled ticketing integrations."""
    integrations = {i.id: i for i in list_ticketing_integrations(repository, tenant_id, enabled_only=True)}
    result = {"synced": 0, "closed": 0, "failed": 0}
    if not integrations:
        return result
    for ref in repository.list_ticket_references(tenant_id):
        integ = integrations.get(ref.integration_id)
        if integ is None or ref.status not in LIVE_TICKET_STATES:
            continue
        try:
            finding = repository.get_finding(ref.finding_id, tenant_id=tenant_id)
            outcome = sync_ticket(repository, ref, integ, finding, session=session)
        except IntegrationError as exc:
            result["failed"] += 1
            logger.warning("Ticket sync failed for %s (%s): %s", ref.external_ticket_id, integ.type, exc)
            continue
        except Exception:
            # One broken ticket must not stop the others.
            result["failed"] += 1
            logger.exception("Unexpected error syncing ticket %s", ref.external_ticket_id)
            continue
        result["synced"] += 1
        result["closed"] += int(outcome["closed"])
    return result


# Ticketing integrations without an encrypted credential can only come from the
# simulated adapters of earlier versions (the real ones refuse to save without
# one). Their tickets were never created in a tracker.
LEGACY_TICKETS_SQL = (
    "UPDATE ticket_references SET status = 'legacy' "
    "WHERE status <> 'legacy' AND integration_id IN ("
    "SELECT id FROM integrations WHERE type IN ('jira', 'servicenow') "
    "AND (secret_reference IS NULL OR secret_reference NOT LIKE 'enc:v1:%'))"
)
LEGACY_INTEGRATIONS_SQL = (
    "UPDATE integrations SET enabled = {false} "
    "WHERE type IN ('jira', 'servicenow') "
    "AND (secret_reference IS NULL OR secret_reference NOT LIKE 'enc:v1:%')"
)
