"""
Canonical technology inventory sync from scan findings.

One observation per (tenant, asset, technology_type, component name). Each
successful scan refreshes last_seen/version metadata so rescanning never leaves
duplicate rows, and a rescan that cannot determine a version keeps the last
known one (see ``core.repository.merge_technology_observation_fields``).
Plugins/themes not observed for ``TECH_INVENTORY_STALE_DAYS`` are pruned.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

from core.models import TechnologyObservation
from core.wordpress_version import (
    collect_detected_plugins,
    finalize_component_detections,
    merge_component_detection,
)

logger = logging.getLogger(__name__)

_THEME_TITLE_RE = re.compile(r"^(?:Theme Identified|Default Theme Present):\s*([a-zA-Z0-9_-]+)")
_PRUNABLE_TYPES = ("WORDPRESS_PLUGIN", "WORDPRESS_THEME")


def _norm_confidence(raw: Optional[str], version: Optional[str]) -> str:
    if not version:
        return "NONE"
    value = str(raw or "").strip().upper()
    return value or "MEDIUM"


def _blank_to_none(version: Optional[str]) -> Optional[str]:
    if version is None:
        return None
    version = str(version).strip()
    if not version or version in ("Unknown", "Not WordPress"):
        return None
    return version


def collect_detected_themes(findings: Sequence) -> List[dict]:
    """Merge theme detections per slug; a known version is never discarded."""
    merged: Dict[str, dict] = {}
    for f in findings:
        if getattr(f, "category", "") == "plugins":
            continue
        raw = getattr(f, "raw_data", None) or {}
        theme = raw.get("theme")
        if not theme and raw.get("type") == "theme":
            theme = raw.get("slug") or raw.get("name")
        if not theme:
            m = _THEME_TITLE_RE.match(getattr(f, "title", "") or "")
            if m:
                theme = m.group(1)
        if not theme or not isinstance(theme, str):
            continue
        merge_component_detection(
            merged,
            theme,
            {
                "slug": theme,
                "version": raw.get("version"),
                "version_confidence": raw.get("version_confidence"),
                "source": raw.get("source") or raw.get("method") or raw.get("detection_method") or "passive",
            },
        )
    return finalize_component_detections(merged)


def _upsert_observation(
    *,
    tenant_id: str,
    asset_id: str,
    technology_type: str,
    name: str,
    version: Optional[str],
    source: str,
    confidence: Optional[str],
    now_iso: str,
) -> None:
    from core.repository import save_technology_observation

    version = _blank_to_none(version)
    save_technology_observation(
        TechnologyObservation(
            tenant_id=tenant_id,
            asset_id=asset_id,
            technology_type=technology_type,
            name=name,
            version=version,
            source=source,
            confidence=_norm_confidence(confidence, version),
            first_seen=now_iso,
            last_seen=now_iso,
            created_at=now_iso,
            updated_at=now_iso,
        )
    )


def _prune_stale_components(
    tenant_id: str,
    asset_id: str,
    observed: Dict[str, List[str]],
    now: datetime,
) -> int:
    from config import TECH_INVENTORY_STALE_DAYS
    from core.repository import prune_technology_observations

    if TECH_INVENTORY_STALE_DAYS <= 0:
        return 0
    cutoff = (now - timedelta(days=TECH_INVENTORY_STALE_DAYS)).isoformat()
    removed = 0
    for technology_type in _PRUNABLE_TYPES:
        removed += prune_technology_observations(
            tenant_id,
            asset_id,
            technology_type=technology_type,
            keep_names=observed.get(technology_type, []),
            older_than_iso=cutoff,
        )
    if removed:
        logger.info(
            "Technology inventory: pruned %d stale component(s) on asset %s (not seen for %d days)",
            removed, asset_id, TECH_INVENTORY_STALE_DAYS,
        )
    return removed


def _refresh_asset_posture(tenant_id: str, asset_id: str) -> None:
    """Mirror the canonical inventory onto the asset posture summary columns."""
    from core.repository import list_technology_observations, update_asset

    obs = list_technology_observations(tenant_id, asset_id=asset_id)
    if not obs:
        return
    posture: Dict[str, Any] = {
        "detected_plugins": json.dumps(sorted({o.name for o in obs if o.technology_type == "WORDPRESS_PLUGIN"})),
        "detected_themes": json.dumps(sorted({o.name for o in obs if o.technology_type == "WORDPRESS_THEME"})),
    }
    core = next((o for o in obs if o.technology_type == "CMS" and o.name == "WordPress"), None)
    if core and core.version:
        posture["wp_version"] = core.version
    update_asset(asset_id, tenant_id=tenant_id, **posture)


def sync_asset_technology_inventory(
    tenant_id: str,
    asset_id: str,
    findings: Sequence,
    *,
    is_wordpress: bool = False,
    wp_version: Optional[str] = None,
    wp_version_source: Optional[str] = None,
    wp_version_confidence: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Persist canonical per-asset technology rows from the latest scan findings.
    Returns summary counts for logging/metrics.
    """
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    saved = 0
    observed: Dict[str, List[str]] = {t: [] for t in _PRUNABLE_TYPES}

    if is_wordpress:
        _upsert_observation(
            tenant_id=tenant_id,
            asset_id=asset_id,
            technology_type="CMS",
            name="WordPress",
            version=wp_version,
            source=wp_version_source or "scan",
            confidence=wp_version_confidence or "MEDIUM",
            now_iso=now_iso,
        )
        saved += 1

    for plugin in collect_detected_plugins(findings):
        slug = plugin.get("slug")
        if not slug:
            continue
        observed["WORDPRESS_PLUGIN"].append(slug)
        _upsert_observation(
            tenant_id=tenant_id,
            asset_id=asset_id,
            technology_type="WORDPRESS_PLUGIN",
            name=slug,
            version=plugin.get("version"),
            source=plugin.get("source") or "plugin_scanner",
            confidence=plugin.get("version_confidence"),
            now_iso=now_iso,
        )
        saved += 1

    for theme in collect_detected_themes(findings):
        slug = theme.get("slug")
        if not slug:
            continue
        observed["WORDPRESS_THEME"].append(slug)
        _upsert_observation(
            tenant_id=tenant_id,
            asset_id=asset_id,
            technology_type="WORDPRESS_THEME",
            name=slug,
            version=theme.get("version"),
            source=theme.get("source") or "theme_scanner",
            confidence=theme.get("version_confidence"),
            now_iso=now_iso,
        )
        saved += 1

    pruned = 0
    if is_wordpress:
        try:
            pruned = _prune_stale_components(tenant_id, asset_id, observed, now)
        except Exception:
            logger.exception("Technology inventory prune failed for asset %s", asset_id)

    try:
        _refresh_asset_posture(tenant_id, asset_id)
    except Exception:
        logger.exception("Asset technology posture update failed for asset %s", asset_id)

    return {
        "observations_written": saved,
        "plugins": len(set(observed["WORDPRESS_PLUGIN"])),
        "themes": len(set(observed["WORDPRESS_THEME"])),
        "pruned": pruned,
    }
