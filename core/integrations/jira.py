"""
SentinelWP - Jira Ticketing Integration Adapter

Talks to the Jira REST API v2, which Jira Cloud and Jira Server / Data Center
both serve. Authentication:
- basic:  username (Cloud: account e-mail) + API token (Cloud) or password;
- bearer: personal access token (Server / Data Center).

Configuration (Integration.config_reference):
  url, project_key, issue_type (default "Bug"), auth_type, username,
  close_transition (optional transition name; default: first transition
  leading to a "done" status), close_resolution (sent only when the workflow
  requires a resolution; default "Done"), labels (optional list, default
  ["sentinelwp"]).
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

PROJECT_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,49}$")
ISSUE_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,49}-\d{1,12}$")
PRIORITY_MAP = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}
_CATEGORY_TO_STATUS = {"new": TICKET_OPEN, "indeterminate": TICKET_IN_PROGRESS, "done": TICKET_DONE}
_WIKI_SPECIAL = re.compile(r"([{}\[\]|])")


def _wiki_escape(text: str) -> str:
    return _WIKI_SPECIAL.sub(r"\\\1", text)


def _noformat(text: str) -> str:
    return "{noformat}\n" + text.replace("{noformat}", "{ noformat }").strip() + "\n{noformat}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class JiraIntegration(BaseTicketingIntegration):
    """Adapter for Jira Cloud & Jira Server / Data Center."""

    @property
    def project_key(self) -> str:
        key = (self.config.get("project_key") or "").strip().upper()
        if not PROJECT_KEY_RE.match(key):
            raise IntegrationError("The Jira project key is missing or invalid (e.g. SEC).")
        return key

    def _issue_path(self, ticket_ref: TicketReference, suffix: str = "") -> str:
        key = (ticket_ref.external_ticket_id or "").strip().upper()
        if not ISSUE_KEY_RE.match(key):
            raise IntegrationError(f"Invalid Jira issue key: {key or '(empty)'}.")
        return f"/rest/api/2/issue/{quote(key)}{suffix}"

    def test_connection(self) -> str:
        me = self.client.request("GET", "/rest/api/2/myself") or {}
        project = self.client.request("GET", f"/rest/api/2/project/{quote(self.project_key)}") or {}
        who = me.get("displayName") or me.get("name") or me.get("emailAddress") or "authenticated user"
        return f"Connected as {who}; project {project.get('key', self.project_key)} ({project.get('name', '')})".strip()

    def _description(self, finding: Finding, target: str) -> str:
        lines = ["h3. SentinelWP finding"]
        lines += [f"*{label}:* {_wiki_escape(value)}" for label, value in ticket_facts(finding, target)]
        if finding.description:
            lines += ["", "h3. Description", _noformat(finding.description)]
        if finding.remediation:
            lines += ["", "h3. Remediation", _noformat(finding.remediation)]
        if finding.reference:
            lines += ["", "h3. References", _noformat(finding.reference)]
        return "\n".join(lines)

    def create_ticket(self, finding: Finding, target: str = "", **kwargs) -> TicketReference:
        labels = self.config.get("labels")
        if not isinstance(labels, list):
            labels = ["sentinelwp"]
        fields = {
            "project": {"key": self.project_key},
            "issuetype": {"name": (self.config.get("issue_type") or "Bug").strip()},
            "summary": ticket_summary(finding),
            "description": self._description(finding, target),
            "labels": [str(lbl).replace(" ", "-") for lbl in labels if str(lbl).strip()],
            "priority": {"name": PRIORITY_MAP.get(finding.priority_band, "Medium")},
        }
        optional = ("priority", "labels")
        try:
            created = self.client.request("POST", "/rest/api/2/issue", json_body={"fields": fields})
        except IntegrationError as exc:
            # Projects whose create screen lacks priority/labels reject those fields: retry without.
            rejected = [f for f in optional if exc.status_code == 400 and f"{f}:" in str(exc)]
            if not rejected:
                raise
            for f in rejected:
                fields.pop(f, None)
            created = self.client.request("POST", "/rest/api/2/issue", json_body={"fields": fields})

        key = (created or {}).get("key", "")
        if not ISSUE_KEY_RE.match(key or ""):
            raise IntegrationError("Jira did not return an issue key.")
        now = _now()
        return TicketReference(
            id=str(uuid.uuid4()),
            tenant_id=self.integration.tenant_id,
            finding_id=finding.id,
            integration_id=self.integration.id,
            external_ticket_id=key,
            external_url=f"{self.client.base_url}/browse/{quote(key)}",
            status=TICKET_OPEN,
            last_sync_at=now,
            created_at=now,
        )

    def sync_ticket_status(self, ticket_ref: TicketReference) -> str:
        issue = self.client.request("GET", self._issue_path(ticket_ref), params={"fields": "status"}) or {}
        category = (((issue.get("fields") or {}).get("status") or {}).get("statusCategory") or {}).get("key", "")
        ticket_ref.status = _CATEGORY_TO_STATUS.get(category, TICKET_OPEN)
        ticket_ref.last_sync_at = _now()
        return ticket_ref.status

    def close_ticket(self, ticket_ref: TicketReference, reason: str = "") -> bool:
        data = self.client.request("GET", self._issue_path(ticket_ref, "/transitions")) or {}
        transitions = data.get("transitions") or []
        wanted = (self.config.get("close_transition") or "").strip().lower()
        if wanted:
            chosen = next((t for t in transitions if (t.get("name") or "").strip().lower() == wanted), None)
        else:
            chosen = next(
                (t for t in transitions
                 if (((t.get("to") or {}).get("statusCategory") or {}).get("key")) == "done"),
                None,
            )
        if not chosen or not chosen.get("id"):
            target = f"'{self.config.get('close_transition')}'" if wanted else "a done status"
            raise IntegrationError(f"No Jira transition to {target} is available for {ticket_ref.external_ticket_id}.")
        body = {"transition": {"id": str(chosen["id"])}}
        try:
            self.client.request("POST", self._issue_path(ticket_ref, "/transitions"), json_body=body)
        except IntegrationError as exc:
            # Workflows whose Done screen requires a resolution reject the bare transition.
            if exc.status_code != 400 or "resolution" not in str(exc).lower():
                raise
            resolution = (self.config.get("close_resolution") or "Done").strip()
            body["fields"] = {"resolution": {"name": resolution}}
            self.client.request("POST", self._issue_path(ticket_ref, "/transitions"), json_body=body)
        if reason:
            try:
                self.add_comment(ticket_ref, reason)
            except IntegrationError:
                pass  # The transition is what matters; the comment is best effort.
        ticket_ref.status = TICKET_DONE
        ticket_ref.last_sync_at = _now()
        return True

    def add_comment(self, ticket_ref: TicketReference, comment: str) -> bool:
        if not (comment or "").strip():
            return False
        self.client.request("POST", self._issue_path(ticket_ref, "/comment"), json_body={"body": comment.strip()})
        ticket_ref.last_sync_at = _now()
        return True

    def get_status(self, ticket_ref: TicketReference) -> str:
        return self.sync_ticket_status(ticket_ref)

    def update_ticket(self, ticket_ref: TicketReference, comment: Optional[str] = None, **kwargs) -> TicketReference:
        """Adds an optional comment and refreshes the status."""
        if comment:
            self.add_comment(ticket_ref, comment)
        self.sync_ticket_status(ticket_ref)
        return ticket_ref
