"""013_scan_technologies

Scans record the technologies identified on the site (platform such as
Joomla or Magento, language, web server, CDN) as a JSON list, so a site
that is not WordPress shows what it runs on instead of only "Not WordPress".

Revision ID: 013_scan_technologies
Revises: 012_legacy_simulated_tickets
Create Date: 2026-12-16 21:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '013_scan_technologies'
down_revision: Union[str, None] = '012_legacy_simulated_tickets'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('scans', sa.Column('technologies', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('scans', 'technologies')
