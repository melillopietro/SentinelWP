"""
SentinelWP - Base Integration Interface
Defines the common contract for ticketing integrations and the pieces they
share: credentials, HTTP client and the ticket text built from a finding.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Optional

from core.models import Finding, Integration, TicketReference

# Normalized ticket states stored in TicketReference.status.
TICKET_OPEN = "open"
TICKET_IN_PROGRESS = "in_progress"
TICKET_DONE = "done"
# Tickets created by the simulated adapters of earlier versions: they do not
# exist in the tracker and are never synced or closed.
TICKET_LEGACY = "legacy"
LIVE_TICKET_STATES = (TICKET_OPEN, TICKET_IN_PROGRESS)

AUTH_TYPES = ("basic", "bearer")
SUMMARY_MAX = 250


def finding_link(finding: Finding) -> str:
    """Absolute link back to the finding when SENTINELWP_PUBLIC_URL is set."""
    base = os.getenv("SENTINELWP_PUBLIC_URL", "").strip().rstrip("/")
    return f"{base}/finding/{finding.id}" if base.startswith(("https://", "http://")) else ""


def ticket_summary(finding: Finding) -> str:
    sev = getattr(finding.severity, "value", finding.severity) or ""
    text = f"[SentinelWP] {str(sev).upper()}: {finding.title or 'Security finding'}"
    text = " ".join(text.split())
    return text if len(text) <= SUMMARY_MAX else text[: SUMMARY_MAX - 1] + "…"


def ticket_facts(finding: Finding, target: str = "") -> list[tuple[str, str]]:
    """Short label/value pairs describing the finding, in display order."""
    sev = getattr(finding.severity, "value", finding.severity) or ""
    facts = [
        ("Severity", str(sev).upper()),
        ("Priority", f"{finding.priority_band} (score {finding.priority_score:.0f})" if finding.priority_band else ""),
        ("Target", target),
        ("Category", finding.category),
        ("CVE", finding.cve_id or ""),
        ("CVSS", f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else ""),
        ("Known exploited (CISA KEV)", "yes" if finding.kev else ""),
        ("SentinelWP finding", finding.id),
        ("Link", finding_link(finding)),
    ]
    return [(k, str(v)) for k, v in facts if v]


class BaseTicketingIntegration(ABC):
    """Abstract base class for ticketing integrations (Jira, ServiceNow)."""

    def __init__(self, integration: Integration, secret_token: Optional[str] = None, session=None):
        self.integration = integration
        self.secret_token = secret_token
        self._session = session
        self._client = None

    @property
    def config(self) -> dict:
        return self.integration.config_reference or {}

    @property
    def base_url(self) -> str:
        return (self.config.get("url") or self.config.get("instance_url") or "").strip()

    def _credential(self) -> str:
        from core.integrations.http import IntegrationError
        from core.integrations.secrets import IntegrationSecretError, decrypt_secret

        if self.secret_token:
            return self.secret_token
        try:
            return decrypt_secret(self.integration.id, self.integration.secret_reference or "")
        except IntegrationSecretError as exc:
            raise IntegrationError(str(exc)) from exc

    @property
    def client(self):
        from core.integrations.http import IntegrationError, IntegrationHTTPClient

        if self._client is None:
            auth_type = (self.config.get("auth_type") or "basic").lower()
            credential = self._credential()
            auth, headers = None, {}
            if auth_type == "bearer":
                headers["Authorization"] = f"Bearer {credential}"
            elif auth_type == "basic":
                username = (self.config.get("username") or "").strip()
                if not username:
                    raise IntegrationError("A username is required for basic authentication.")
                # UTF-8 per RFC 7617; requests would otherwise encode str as Latin-1 and fail on e.g. "€".
                auth = (username.encode("utf-8"), credential.encode("utf-8"))
            else:
                raise IntegrationError(f"Unsupported authentication type: {auth_type}.")
            self._client = IntegrationHTTPClient(
                self.base_url,
                breaker_name=f"ticketing:{self.integration.id}",
                auth=auth,
                headers=headers,
                session=self._session,
            )
        return self._client

    @abstractmethod
    def test_connection(self) -> str:
        """Checks credentials and configuration; returns a short description."""

    @abstractmethod
    def create_ticket(self, finding: Finding, **kwargs) -> TicketReference:
        """Creates an external ticket for the given finding."""

    @abstractmethod
    def sync_ticket_status(self, ticket_ref: TicketReference) -> str:
        """Reads the external status into ticket_ref and returns the normalized status."""

    @abstractmethod
    def close_ticket(self, ticket_ref: TicketReference, reason: str = "") -> bool:
        """Closes the external ticket upon finding resolution/verification."""

    @abstractmethod
    def add_comment(self, ticket_ref: TicketReference, comment: str) -> bool:
        """Adds a comment (or work note) to the external ticket."""
