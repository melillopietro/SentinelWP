"""Test helper: start a test from an empty tenant.

Tests used to rely on save_tenant() being an INSERT OR REPLACE, which
deleted the tenant row and cascaded to all of its data. save_tenant is now
an UPSERT (re-saving must never erase data), so tests that want a clean
tenant say so explicitly.
"""
from core import repository


def recreate_tenant(tenant):
    """Delete the tenant (and, by cascade, its data) and save it again.

    A tenant using the same slug under another id is removed too, so fixed
    slugs can be reused across tests.
    """
    conn = repository._get_conn()
    conn.execute("DELETE FROM tenants WHERE id = ? OR slug = ?", (tenant.id, tenant.slug))
    conn.commit()
    repository.save_tenant(tenant)
    return tenant
