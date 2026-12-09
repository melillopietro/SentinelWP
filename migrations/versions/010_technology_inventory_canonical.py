"""010_technology_inventory_canonical

Canonical technology inventory:
  - collapses legacy duplicate technology_observations rows (before v5.0.1 every
    completed scan inserted a new row per component), keeping the most recent
    row, the earliest first_seen and the last known version;
  - enforces one row per (tenant_id, asset_id, technology_type, name) with a
    unique index so rescans upsert instead of duplicating.

Revision ID: 010_technology_inventory_canonical
Revises: 009_sprint11_schema_parity
Create Date: 2026-12-09 11:30:00.000000
"""
from typing import Sequence, Union
from alembic import op

revision: str = '010_technology_inventory_canonical'
down_revision: Union[str, None] = '009_sprint11_schema_parity'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Carry the last known version / earliest first_seen onto the keeper row.
    op.execute(
        """
        WITH ranked AS (
            SELECT id, tenant_id, asset_id, technology_type, name,
                   ROW_NUMBER() OVER (
                       PARTITION BY tenant_id, asset_id, technology_type, name
                       ORDER BY last_seen DESC, id DESC
                   ) AS rn
            FROM technology_observations
        ),
        agg AS (
            SELECT tenant_id, asset_id, technology_type, name,
                   MIN(first_seen) AS first_seen
            FROM technology_observations
            GROUP BY tenant_id, asset_id, technology_type, name
            HAVING COUNT(*) > 1
        ),
        known AS (
            SELECT DISTINCT ON (tenant_id, asset_id, technology_type, name)
                   tenant_id, asset_id, technology_type, name, version, confidence, source
            FROM technology_observations
            WHERE version IS NOT NULL AND version <> ''
            ORDER BY tenant_id, asset_id, technology_type, name, last_seen DESC
        )
        UPDATE technology_observations t
        SET first_seen = agg.first_seen,
            version = COALESCE(NULLIF(t.version, ''), known.version),
            confidence = CASE WHEN NULLIF(t.version, '') IS NULL AND known.version IS NOT NULL
                              THEN known.confidence ELSE t.confidence END,
            source = CASE WHEN NULLIF(t.version, '') IS NULL AND known.version IS NOT NULL
                          THEN known.source ELSE t.source END
        FROM ranked
        JOIN agg USING (tenant_id, asset_id, technology_type, name)
        LEFT JOIN known USING (tenant_id, asset_id, technology_type, name)
        WHERE ranked.id = t.id AND ranked.rn = 1
        """
    )
    # 2. Drop the non-keeper duplicates.
    op.execute(
        """
        DELETE FROM technology_observations t
        USING (
            SELECT id, ROW_NUMBER() OVER (
                PARTITION BY tenant_id, asset_id, technology_type, name
                ORDER BY last_seen DESC, id DESC
            ) AS rn
            FROM technology_observations
        ) ranked
        WHERE ranked.id = t.id AND ranked.rn > 1
        """
    )
    # 3. Enforce canonical identity.
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_tech_obs_identity "
        "ON technology_observations (tenant_id, asset_id, technology_type, name)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_tech_obs_identity")
