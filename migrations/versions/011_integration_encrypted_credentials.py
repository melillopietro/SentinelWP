"""011_integration_encrypted_credentials

Ticketing integrations store their credential encrypted in
integrations.secret_reference ("enc:v1:<Fernet token>"), which is longer than
the 128 characters the column allowed. Widen it to TEXT.

Revision ID: 011_integration_encrypted_credentials
Revises: 010_technology_inventory_canonical
Create Date: 2026-12-14 10:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '011_integration_encrypted_credentials'
down_revision: Union[str, None] = '010_technology_inventory_canonical'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column(
        'integrations', 'secret_reference',
        existing_type=sa.String(length=128), type_=sa.Text(),
        existing_nullable=False, existing_server_default='',
    )


def downgrade() -> None:
    # Encrypted credentials do not fit in 128 characters: drop them first.
    op.execute("UPDATE integrations SET secret_reference = '' WHERE length(secret_reference) > 128")
    op.alter_column(
        'integrations', 'secret_reference',
        existing_type=sa.Text(), type_=sa.String(length=128),
        existing_nullable=False, existing_server_default='',
    )
