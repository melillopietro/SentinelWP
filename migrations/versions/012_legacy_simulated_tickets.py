"""012_legacy_simulated_tickets

Before real Jira / ServiceNow integrations, the adapters invented ticket keys
without contacting any server and "Create Ticket" created a placeholder
integration with no credential. Mark those tickets 'legacy' so they are never
synced or auto-closed (their keys could match unrelated real issues once the
integration points at a real tracker), and disable the placeholders.

Revision ID: 012_legacy_simulated_tickets
Revises: 011_integration_encrypted_credentials
Create Date: 2026-12-14 12:00:00.000000
"""
from typing import Sequence, Union

from alembic import op

revision: str = '012_legacy_simulated_tickets'
down_revision: Union[str, None] = '011_integration_encrypted_credentials'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_CREDENTIAL_LESS = (
    "SELECT id FROM integrations WHERE type IN ('jira', 'servicenow') "
    "AND (secret_reference IS NULL OR secret_reference NOT LIKE 'enc:v1:%')"
)


def upgrade() -> None:
    op.execute(
        "UPDATE ticket_references SET status = 'legacy' "
        f"WHERE status <> 'legacy' AND integration_id IN ({_CREDENTIAL_LESS})"
    )
    op.execute(
        "UPDATE integrations SET enabled = false WHERE type IN ('jira', 'servicenow') "
        "AND (secret_reference IS NULL OR secret_reference NOT LIKE 'enc:v1:%')"
    )


def downgrade() -> None:
    # The previous statuses are not recorded; legacy tickets stay as they are.
    pass
