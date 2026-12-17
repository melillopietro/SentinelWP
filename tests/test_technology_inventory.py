"""Technology inventory catalog and per-asset canonical versioning."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from core import repository
from core.models import Asset, Finding, Severity, TechnologyObservation, Tenant, User, UserRole, UserStatus
from core.technology_inventory import (
    collect_detected_themes,
    sync_asset_technology_inventory,
)
from core.wordpress_version import collect_detected_plugins

TENANT = "tech-inv-tenant"


@pytest.fixture(autouse=True)
def _db():
    repository.init_db(force=True)
    # Start from an empty tenant: deleting it cascades to its assets and
    # technology observations (re-saving it no longer does).
    conn = repository._get_conn()
    conn.execute("DELETE FROM tenants WHERE id = ?", (TENANT,))
    conn.commit()
    repository.save_tenant(Tenant(id=TENANT, name="Tech", slug="tech-inv"))
    asset = Asset(
        tenant_id=TENANT,
        canonical_url="https://wp.example.com",
        hostname="wp.example.com",
        display_name="WP Test",
    )
    repository.save_asset(asset)
    yield TENANT, asset.id


def _plugin(slug, version, conf, source="page HTML"):
    return Finding(
        category="plugins",
        title=f"Plugin Detected: {slug}",
        severity=Severity.INFO,
        raw_data={"slug": slug, "version": version, "version_confidence": conf, "source": source},
    )


def _theme(slug, version, conf):
    return Finding(
        category="information_disclosure",
        title=f"Theme Identified: {slug}",
        severity=Severity.INFO,
        raw_data={"theme": slug, "version": version, "version_confidence": conf},
    )


def _obs_by_name(tid, asset_id):
    return {o.name: o for o in repository.list_technology_observations(tid, asset_id=asset_id)}


# --------------------------------------------------------------------------- collectors

def test_collect_detected_themes_merges_confidence(_db):
    findings = [
        _theme("twentytwentyfour", None, "low"),
        Finding(
            category="information_disclosure",
            title="Default Theme Present: twentytwentyfour",
            severity=Severity.LOW,
            raw_data={"theme": "twentytwentyfour", "slug": "twentytwentyfour", "version": "1.2", "version_confidence": "high"},
        ),
    ]
    themes = collect_detected_themes(findings)
    assert len(themes) == 1
    assert themes[0]["slug"] == "twentytwentyfour"
    assert themes[0]["version"] == "1.2"


def test_collect_detected_plugins_never_drops_known_version():
    # High-confidence finding first, then a versionless finding: version must survive.
    plugins = collect_detected_plugins([
        _plugin("woocommerce", "8.0.0", "high"),
        _plugin("woocommerce", None, "high"),
        _plugin("woocommerce", "", None),
    ])
    assert plugins == [
        {"slug": "woocommerce", "version": "8.0.0", "version_confidence": "high", "source": "page HTML"}
    ]


def test_collect_detected_plugins_versionless_is_confidence_none():
    plugins = collect_detected_plugins([_plugin("akismet", "", None, source="directory probe")])
    assert plugins[0]["version"] is None
    assert plugins[0]["version_confidence"] == "none"


def test_collect_detected_plugins_prefers_higher_confidence_version():
    plugins = collect_detected_plugins([
        _plugin("elementor", "3.0.0", "low"),
        _plugin("elementor", "3.1.0", "high"),
        _plugin("elementor", "3.2.0", "low"),
    ])
    assert plugins[0]["version"] == "3.1.0"


# --------------------------------------------------------------------------- sync

def test_sync_inventory_canonical_per_asset(_db):
    tid, asset_id = _db
    sync_asset_technology_inventory(
        tid,
        asset_id,
        [
            _plugin("woocommerce", "8.0.0", "high"),
            _plugin("woocommerce", "8.1.0", "low"),
            _theme("storefront", "4.0", "high"),
        ],
        is_wordpress=True,
        wp_version="6.8.2",
        wp_version_source="meta_generator",
        wp_version_confidence="high",
    )
    by_name = _obs_by_name(tid, asset_id)
    assert by_name["WordPress"].version == "6.8.2"
    assert by_name["woocommerce"].version == "8.0.0"
    assert by_name["storefront"].version == "4.0"

    sync_asset_technology_inventory(
        tid, asset_id, [_plugin("woocommerce", "9.0.0", "high")], is_wordpress=True, wp_version="6.8.2",
    )
    woo_rows = [o for o in repository.list_technology_observations(tid, asset_id=asset_id) if o.name == "woocommerce"]
    assert len(woo_rows) == 1
    assert woo_rows[0].version == "9.0.0"

    catalog = repository.aggregate_technology_catalog(tid)
    woo_plugin = [c for c in catalog if c.name == "woocommerce" and c.technology_type == "WORDPRESS_PLUGIN"]
    assert len(woo_plugin) == 1
    assert woo_plugin[0].version == "9.0.0"
    assets_v9 = repository.list_assets_by_technology(
        tid, technology_type="WORDPRESS_PLUGIN", name="woocommerce", version="9.0.0"
    )
    assert len(assets_v9) == 1


def test_rescan_without_version_preserves_known_versions(_db):
    tid, asset_id = _db
    sync_asset_technology_inventory(
        tid, asset_id,
        [_plugin("woocommerce", "8.0.0", "high", source="readme.txt Stable tag"), _theme("astra", "4.1", "high")],
        is_wordpress=True, wp_version="6.8.2", wp_version_source="meta_generator", wp_version_confidence="high",
    )
    # Passive / WAF-limited rescan: components seen but no versions, core version unknown.
    sync_asset_technology_inventory(
        tid, asset_id,
        [_plugin("woocommerce", None, None), _theme("astra", "", "none")],
        is_wordpress=True, wp_version="Unknown",
    )
    by_name = _obs_by_name(tid, asset_id)
    assert by_name["WordPress"].version == "6.8.2"
    assert by_name["WordPress"].confidence == "HIGH"
    assert by_name["woocommerce"].version == "8.0.0"
    assert by_name["woocommerce"].confidence == "HIGH"
    assert by_name["woocommerce"].source == "readme.txt Stable tag"
    assert by_name["astra"].version == "4.1"

    asset = repository.get_asset(asset_id, tenant_id=tid)
    assert asset.wp_version == "6.8.2"
    assert json.loads(asset.detected_plugins) == ["woocommerce"]
    assert json.loads(asset.detected_themes) == ["astra"]


def test_unknown_version_component_is_stored_as_null_with_none_confidence(_db):
    tid, asset_id = _db
    sync_asset_technology_inventory(tid, asset_id, [_plugin("akismet", "", None)], is_wordpress=True)
    akismet = _obs_by_name(tid, asset_id)["akismet"]
    assert akismet.version is None
    assert akismet.confidence == "NONE"


def test_stale_components_are_pruned_after_retention(_db, monkeypatch):
    tid, asset_id = _db
    import config
    monkeypatch.setattr(config, "TECH_INVENTORY_STALE_DAYS", 30)

    sync_asset_technology_inventory(
        tid, asset_id,
        [_plugin("old-plugin", "1.0", "high"), _plugin("recent-plugin", "2.0", "high"), _theme("old-theme", "1.0", "high")],
        is_wordpress=True,
    )
    conn = repository._get_conn()
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    recent = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    conn.execute("UPDATE technology_observations SET last_seen = ? WHERE name IN ('old-plugin', 'old-theme')", (old,))
    conn.execute("UPDATE technology_observations SET last_seen = ? WHERE name = 'recent-plugin'", (recent,))
    conn.commit()

    result = sync_asset_technology_inventory(tid, asset_id, [_plugin("woocommerce", "9.0", "high")], is_wordpress=True)
    names = set(_obs_by_name(tid, asset_id))
    assert "old-plugin" not in names
    assert "old-theme" not in names
    assert "recent-plugin" in names  # not seen this scan, but within the retention window
    assert "woocommerce" in names
    assert "WordPress" in names  # core row is never pruned
    assert result["pruned"] == 2
    asset = repository.get_asset(asset_id, tenant_id=tid)
    assert json.loads(asset.detected_plugins) == ["recent-plugin", "woocommerce"]


def test_non_wordpress_scan_does_not_prune(_db, monkeypatch):
    tid, asset_id = _db
    sync_asset_technology_inventory(tid, asset_id, [_plugin("old-plugin", "1.0", "high")], is_wordpress=True)
    conn = repository._get_conn()
    conn.execute(
        "UPDATE technology_observations SET last_seen = ?",
        ((datetime.now(timezone.utc) - timedelta(days=400)).isoformat(),),
    )
    conn.commit()
    sync_asset_technology_inventory(tid, asset_id, [], is_wordpress=False)
    assert "old-plugin" in _obs_by_name(tid, asset_id)


# --------------------------------------------------------------------------- persistence

def _insert_raw(conn, asset_id, name, version, last_seen, first_seen=None, confidence="LOW"):
    conn.execute(
        """
        INSERT INTO technology_observations (
            id, tenant_id, asset_id, technology_type, name, version, source, confidence,
            eol_status, first_seen, last_seen, created_at, updated_at
        ) VALUES (?, ?, ?, 'WORDPRESS_PLUGIN', ?, ?, 'legacy', ?, NULL, ?, ?, ?, ?)
        """,
        (str(uuid.uuid4()), TENANT, asset_id, name, version, confidence,
         first_seen or last_seen, last_seen, last_seen, last_seen),
    )


def test_init_db_collapses_legacy_duplicates_and_enforces_uniqueness(_db):
    tid, asset_id = _db
    conn = repository._get_conn()
    conn.execute("DROP INDEX IF EXISTS uq_tech_obs_identity")
    _insert_raw(conn, asset_id, "woocommerce", "7.0.0", "2026-01-01T00:00:00+00:00", confidence="HIGH")
    _insert_raw(conn, asset_id, "woocommerce", "8.0.0", "2026-02-01T00:00:00+00:00", confidence="HIGH")
    _insert_raw(conn, asset_id, "woocommerce", None, "2026-03-01T00:00:00+00:00", confidence="NONE")
    conn.commit()

    repository.init_db(force=True)

    rows = [o for o in repository.list_technology_observations(tid, asset_id=asset_id) if o.name == "woocommerce"]
    assert len(rows) == 1
    assert rows[0].version == "8.0.0"  # last known version carried onto the newest row
    assert rows[0].first_seen == "2026-01-01T00:00:00+00:00"

    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        _insert_raw(conn, asset_id, "woocommerce", "9.0.0", "2026-04-01T00:00:00+00:00")
    conn.rollback()


def test_save_observation_heals_duplicates_and_returns_canonical_row(_db):
    tid, asset_id = _db
    conn = repository._get_conn()
    conn.execute("DROP INDEX IF EXISTS uq_tech_obs_identity")
    _insert_raw(conn, asset_id, "elementor", "3.0.0", "2026-01-01T00:00:00+00:00")
    _insert_raw(conn, asset_id, "elementor", "3.1.0", "2026-02-01T00:00:00+00:00")
    conn.commit()

    saved = repository.save_technology_observation(TechnologyObservation(
        tenant_id=tid, asset_id=asset_id, technology_type="WORDPRESS_PLUGIN", name="elementor",
        version="3.2.0", source="readme", confidence="HIGH", eol_status="supported",
    ))
    rows = [o for o in repository.list_technology_observations(tid, asset_id=asset_id) if o.name == "elementor"]
    assert len(rows) == 1
    assert rows[0].id == saved.id
    assert rows[0].version == "3.2.0"
    assert rows[0].eol_status == "supported"
    assert saved.first_seen == "2026-01-01T00:00:00+00:00"


# --------------------------------------------------------------------------- routes

@pytest.fixture
def client(_db):
    from app import app

    tid, asset_id = _db
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    admin = User(
        id="tech-admin-1", tenant_id=tid, username="tech_admin", password_hash="x",
        role=UserRole.ADMIN, status=UserStatus.ACTIVE,
    )
    repository.save_user(admin)
    c = app.test_client()
    with c.session_transaction() as sess:
        sess["user_id"] = admin.id
        sess["username"] = admin.username
        sess["role"] = "admin"
        sess["tenant_id"] = tid
    sync_asset_technology_inventory(
        tid, asset_id,
        [_plugin("woocommerce", "9.1.0", "high"), _plugin("akismet", "", None), _theme("astra", "", "none")],
        is_wordpress=True, wp_version="6.8.2", wp_version_confidence="high",
    )
    return c


def test_technologies_tab_lists_catalog_with_links(client):
    resp = client.get("/assets?tab=technologies")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    for name in ("woocommerce", "akismet", "astra", "WordPress"):
        assert name in body
    assert "component_type=WORDPRESS_PLUGIN" in body
    assert "onclick=\"window.location" not in body
    assert "No technologies recorded yet" not in body


def test_technologies_badge_visible_on_other_tabs(client):
    resp = client.get("/assets?tab=inventory")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    tab_start = body.index("tab=technologies")
    tab_snippet = body[tab_start:tab_start + 600]
    assert '<span class="tab-badge">4</span>' in tab_snippet


def test_technologies_filters(client):
    body = client.get("/assets?tab=technologies&type_filter=WORDPRESS_THEME").get_data(as_text=True)
    assert "astra" in body and "<strong>woocommerce</strong>" not in body
    assert ">Reset<" in body
    body = client.get("/assets?tab=technologies&tech_q=woo").get_data(as_text=True)
    assert "<strong>woocommerce</strong>" in body and "<strong>akismet</strong>" not in body
    empty_filtered = client.get("/assets?tab=technologies&tech_q=doesnotexist").get_data(as_text=True)
    assert "No technologies match the current filters." in empty_filtered
    assert "No technologies recorded yet" not in empty_filtered


def test_app_favicon_and_csp_first_party_only(client):
    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    assert fav.content_type.startswith("image/svg+xml")
    page = client.get("/assets?tab=technologies")
    csp = page.headers.get("Content-Security-Policy", "")
    # Fonts fall back to the system stack; no third-party font or script hosts.
    assert "fonts.googleapis.com" not in csp
    assert "fonts.gstatic.com" not in csp
    assert "font-src 'self' data:" in csp


def test_technologies_drill_down_known_and_unknown_version(client):
    resp = client.get("/assets?tab=technologies&name=woocommerce&component_type=WORDPRESS_PLUGIN&version=9.1.0")
    assert resp.status_code == 200
    assert "WP Test" in resp.get_data(as_text=True)

    resp = client.get("/assets?tab=technologies&name=astra&component_type=WORDPRESS_THEME&version=")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Version unknown" in body and "WP Test" in body

    resp = client.get("/assets?tab=technologies&name=woocommerce&component_type=WORDPRESS_PLUGIN&version=1.0.0")
    assert "No assets linked to this technology entry." in resp.get_data(as_text=True)


def test_technologies_drill_down_escapes_untrusted_params(client):
    resp = client.get("/assets?tab=technologies&name=%3Cscript%3Ex%3C/script%3E&component_type=WORDPRESS_PLUGIN&tech_q=%27%3Balert(1)//")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "<script>x</script>" not in body


def test_technologies_empty_state_is_english(_db):
    from app import app

    app.config["TESTING"] = True
    c = app.test_client()
    with c.session_transaction() as sess:
        sess["user_id"] = "x"
        sess["username"] = "viewer"
        sess["role"] = "admin"
        sess["tenant_id"] = "empty-tenant-tech"
    repository.save_tenant(Tenant(id="empty-tenant-tech", name="Empty", slug="empty-tech"))
    body = c.get("/assets?tab=technologies").get_data(as_text=True)
    assert "No technologies recorded yet" in body
