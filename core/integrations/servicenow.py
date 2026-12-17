"""
SentinelWP - ServiceNow Ticketing Integration Adapter

Talks to the ServiceNow Table API (/api/now/table/<table>). Authentication:
- basic:  integration user + password;
- bearer: OAuth access token.

Configuration (Integration.config_reference):
  url (or instance_url), table (default "incident"; "sn_si_incident" for
  Security Incident Response), auth_type, username, assignment_group
  (optional, name or sys_id), close_code, resolve_state, done_states,
  comment_field ("work_notes" default, or "comments").
The credential is stored encrypted in Integration.secret_reference.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

from core.integrations.base import (
    TICKET_DONE,
    TICKET_IN_PROGRESS,
    TICKET_OPEN,
    BaseTicketingIntegration,
    ticket_facts,
    ticket_summary,
)
from core.integrations.http import IntegrationError
from core.models import Finding, TicketReference

TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{1,79}$")
NUMBER_RE = re.compile(r"^[A-Za-z0-9_]{3,40}$")
SYS_ID_RE = re.compile(r"^[0-9a-f]{32}$")
# Encoded-query metacharacters (^, =) are refused so a name cannot add conditions.
GROUP_NAME_RE = re.compile(r"^[^\^=]{1,120}$")

# Urgency / impact (1 = high, 3 = low) from the SentinelWP priority band.
URGENCY_IMPACT = {"P1": ("1", "1"), "P2": ("2", "1"), "P3": ("2", "2"), "P4": ("3", "3")}

# Per-table state defaults: open states, done states, state used to resolve.
TABLE_STATES = {
    # "Solution provided" is the close code of current releases (older instances used "Solved (Permanently)").
    "incident": {"open": {"1"}, "done": {"6", "7", "8"}, "resolve": "6", "close_code": "Solution provided"},
    "sn_si_incident": {"open": {"10"}, "done": {"3", "7"}, "resolve": "3", "close_code": "Resolved"},
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ServiceNowIntegration(BaseTicketingIntegration):
    """Adapter for ServiceNow Incident / Security Incident Response tables."""

    @property
    def table(self) -> str:
        table = (self.config.get("table") or "incident").strip().lower()
        if not TABLE_RE.match(table):
            raise IntegrationError("The ServiceNow table name is invalid.")
        return table

    def _states(self) -> dict:
        defaults = TABLE_STATES.get(self.table, TABLE_STATES["incident"])
        done = self.config.get("done_states")
        return {
            "open": defaults["open"],
            "done": {str(s) for s in done} if isinstance(done, list) and done else defaults["done"],
            "resolve": str(self.config.get("resolve_state") or defaults["resolve"]),
            "close_code": (self.config.get("close_code") or "").strip() or defaults["close_code"],
        }

    def _normalize(self, state_value: str) -> str:
        states = self._states()
        if state_value in states["done"]:
            return TICKET_DONE
        if not state_value or state_value in states["open"]:
            return TICKET_OPEN
        return TICKET_IN_PROGRESS

    def test_connection(self) -> str:
        self.client.request(
            "GET", f"/api/now/table/{self.table}", params={"sysparm_limit": "1", "sysparm_fields": "sys_id"}
        )
        return f"Connected; table {self.table} is readable"

    def _description(self, finding: Finding, target: str) -> str:
        lines = [f"{label}: {value}" for label, value in ticket_facts(finding, target)]
        for title, body in (("Description", finding.description), ("Remediation", finding.remediation),
                            ("References", finding.reference)):
            if body:
                lines += ["", f"{title}:", body.strip()]
        return "\n".join(lines)

    def create_ticket(self, finding: Finding, target: str = "", **kwargs) -> TicketReference:
        urgency, impact = URGENCY_IMPACT.get(finding.priority_band, ("2", "2"))
        body = {
            "short_description": ticket_summary(finding)[:160],
            "description": self._description(finding, target),
            "urgency": urgency,
            "impact": impact,
            "correlation_id": finding.id,
            "correlation_display": "SentinelWP",
        }
        params = {"sysparm_fields": "sys_id,number,state"}
        group = (self.config.get("assignment_group") or "").strip()
        if group:
            body["assignment_group"] = self._group_sys_id(group)
        created = self.client.request("POST", f"/api/now/table/{self.table}", json_body=body, params=params) or {}
        result = created.get("result") or {}
        number, sys_id = result.get("number", ""), result.get("sys_id", "")
        if not NUMBER_RE.match(number or "") or not SYS_ID_RE.match(sys_id or ""):
            raise IntegrationError("ServiceNow did not return a record number.")
        now = _now()
        record_uri = quote(f"{self.table}.do?sys_id={sys_id}", safe="")
        return TicketReference(
            id=str(uuid.uuid4()),
            tenant_id=self.integration.tenant_id,
            finding_id=finding.id,
            integration_id=self.integration.id,
            external_ticket_id=number,
            external_url=f"{self.client.base_url}/nav_to.do?uri={record_uri}",
            status=self._normalize(str(result.get("state") or "")),
            last_sync_at=now,
            created_at=now,
        )

    def _group_sys_id(self, group: str) -> str:
        """Accept a sys_id as is; resolve a group name to its sys_id."""
        if SYS_ID_RE.match(group):
            return group
        if not GROUP_NAME_RE.match(group):
            raise IntegrationError("The assignment group name contains unsupported characters.")
        data = self.client.request(
            "GET", "/api/now/table/sys_user_group",
            params={"sysparm_query": f"name={group}", "sysparm_limit": "1", "sysparm_fields": "sys_id"},
        ) or {}
        rows = data.get("result") or []
        if not rows or not SYS_ID_RE.match(rows[0].get("sys_id", "")):
            raise IntegrationError(f"ServiceNow assignment group '{group}' was not found.")
        return rows[0]["sys_id"]

    def _lookup(self, ticket_ref: TicketReference) -> dict:
        number = (ticket_ref.external_ticket_id or "").strip()
        if not NUMBER_RE.match(number):
            raise IntegrationError(f"Invalid ServiceNow record number: {number or '(empty)'}.")
        data = self.client.request(
            "GET", f"/api/now/table/{self.table}",
            params={"sysparm_query": f"number={number}", "sysparm_limit": "1", "sysparm_fields": "sys_id,number,state"},
        ) or {}
        rows = data.get("result") or []
        if not rows or not SYS_ID_RE.match(rows[0].get("sys_id", "")):
            raise IntegrationError(f"ServiceNow record {number} was not found.", 404)
        return rows[0]

    def sync_ticket_status(self, ticket_ref: TicketReference) -> str:
        record = self._lookup(ticket_ref)
        ticket_ref.status = self._normalize(str(record.get("state") or ""))
        ticket_ref.last_sync_at = _now()
        return ticket_ref.status

    def close_ticket(self, ticket_ref: TicketReference, reason: str = "") -> bool:
        record = self._lookup(ticket_ref)
        states = self._states()
        body = {"state": states["resolve"], "close_notes": (reason or "Resolved in SentinelWP").strip()}
        if states["close_code"]:
            body["close_code"] = states["close_code"]
        self.client.request("PATCH", f"/api/now/table/{self.table}/{record['sys_id']}", json_body=body)
        ticket_ref.status = TICKET_DONE
        ticket_ref.last_sync_at = _now()
        return True

    def add_comment(self, ticket_ref: TicketReference, comment: str) -> bool:
        if not (comment or "").strip():
            return False
        field = "comments" if self.config.get("comment_field") == "comments" else "work_notes"
        record = self._lookup(ticket_ref)
        self.client.request("PATCH", f"/api/now/table/{self.table}/{record['sys_id']}",
                            json_body={field: comment.strip()})
        ticket_ref.last_sync_at = _now()
        return True

    def update_ticket(self, ticket_ref: TicketReference, comment: Optional[str] = None, **kwargs) -> TicketReference:
        if comment:
            self.add_comment(ticket_ref, comment)
        self.sync_ticket_status(ticket_ref)
        return ticket_ref
