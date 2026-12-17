"""
WordPress core version parsing and comparison helpers.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Sequence

from core.vulnerability_intelligence.version_matcher import compare_versions, parse_version

# Latest security/maintenance release per major.minor branch (SentinelWP curated).
# Updated for WordPress 7.1.2 (2026-09-22).
WORDPRESS_LATEST_BY_BRANCH: dict[str, str] = {
    "7.1": "7.1.2",
    "7.0": "7.0.4",
    "6.9": "6.9.7",
    "6.8": "6.8.8",
    "6.7": "6.7.7",
    "6.6": "6.6.7",
    "6.5": "6.5.10",
    "6.4": "6.4.10",
    "6.3": "6.3.10",
    "6.2": "6.2.11",
    "6.1": "6.1.12",
    "6.0": "6.0.14",
}

_NON_VERSION_LABELS = frozenset(
    {"unknown", "not wordpress", "not detected", "n/a", ""}
)


def normalize_wp_version_label(version: Optional[str]) -> Optional[str]:
    if not version:
        return None
    cleaned = version.strip()
    if cleaned.lower() in _NON_VERSION_LABELS:
        return None
    if not re.match(r"^\d+\.\d+(\.\d+)?", cleaned):
        return None
    return cleaned


def version_tuple(version: str) -> Optional[tuple]:
    return parse_version(normalize_wp_version_label(version) or "")


def compare_wp_versions(a: str, b: str) -> Optional[int]:
    """Return -1/0/1 if both parse; None if either is invalid."""
    ta = version_tuple(a)
    tb = version_tuple(b)
    if ta is None or tb is None:
        return None
    return compare_versions(ta, tb)


def is_version_less_than(detected: str, fixed_in: str) -> bool:
    cmp = compare_wp_versions(detected, fixed_in)
    return cmp is not None and cmp < 0


def branch_key(version: str) -> Optional[str]:
    norm = normalize_wp_version_label(version)
    if not norm:
        return None
    parts = norm.split(".")
    if len(parts) < 2:
        return None
    return f"{parts[0]}.{parts[1]}"


def _feed_patched_versions() -> List[str]:
    try:
        from core.vulnerability_intelligence.repository import get_core_patched_versions

        return get_core_patched_versions()
    except Exception:
        return []


def latest_by_branch() -> Dict[str, str]:
    """Latest security release per tracked branch.

    The curated table is a floor: the local vulnerability feed lists every
    backport WordPress ships (e.g. 6.7.12), so a newer patched version found
    there wins, and a branch newer than the table's newest is tracked too.
    Older branches the table does not track stay untracked (they get the
    "branch outdated" finding instead).
    """
    latest = dict(WORDPRESS_LATEST_BY_BRANCH)
    newest_tracked = max((version_tuple(b) or (0,) for b in latest), default=(0,))
    for version in _feed_patched_versions():
        norm = normalize_wp_version_label(version)
        key = branch_key(norm) if norm else None
        if not key:
            continue
        current = latest.get(key)
        if current is None:
            if (version_tuple(key) or (0,)) <= newest_tracked:
                continue
            latest[key] = norm
        elif is_version_less_than(current, norm):
            latest[key] = norm
    return latest


def recommended_security_release(version: str) -> Optional[str]:
    key = branch_key(version)
    if not key:
        return None
    return latest_by_branch().get(key)


def latest_wordpress_release() -> str:
    """Newest release across the tracked branches."""
    return max(
        latest_by_branch().values(),
        key=lambda v: version_tuple(v) or (0,),
    )


def is_untracked_legacy_branch(version: str) -> bool:
    """True for a branch older than every branch SentinelWP tracks (e.g. 5.9).

    Those branches get no curated security release, so the generic
    "update on this branch" check alone would stay silent.
    """
    key = branch_key(version)
    tracked = latest_by_branch()
    if not key or key in tracked:
        return False
    oldest = min(
        tracked,
        key=lambda b: version_tuple(b) or (0,),
    )
    return is_version_less_than(version, oldest)


def extract_wordpress_version(findings: Sequence) -> Optional[str]:
    """
    Prefer version from WordPress detector findings, not plugin/theme assets.
    """
    for f in findings:
        raw = getattr(f, "raw_data", None) or {}
        if raw.get("is_wordpress") and raw.get("version"):
            return normalize_wp_version_label(str(raw.get("version")))
    for f in findings:
        raw = getattr(f, "raw_data", None) or {}
        if raw.get("version_source"):
            return normalize_wp_version_label(str(raw.get("version")))
        title = getattr(f, "title", "") or ""
        if title.startswith("WordPress Version Exposed:"):
            return normalize_wp_version_label(str(raw.get("version")))
    return None


_DETECTION_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1, "none": 0}


def normalize_detection_confidence(version: Optional[str], raw_confidence: Optional[str]) -> str:
    """Normalise a scanner ``version_confidence``; no version always means ``none``."""
    if version is None or str(version).strip() == "":
        return "none"
    conf = str(raw_confidence or "").strip().lower()
    return conf if conf in _DETECTION_CONFIDENCE_RANK else "low"


def merge_component_detection(merged: Dict[str, dict], key: str, entry: dict) -> None:
    """
    Merge one detection into ``merged[key]``.

    The entry with the most reliable version wins; a detection without a version
    (rank 0) can never overwrite one that carries a version, so a concrete
    version reported by any scanner stage is never lost.
    """
    version = entry.get("version")
    if version is not None and str(version).strip() == "":
        version = None
    conf = normalize_detection_confidence(version, entry.get("version_confidence"))
    rank = _DETECTION_CONFIDENCE_RANK[conf]
    candidate = dict(entry, version=version, version_confidence=conf, _rank=rank)
    prev = merged.get(key)
    if prev is None or rank > prev["_rank"]:
        merged[key] = candidate


def finalize_component_detections(merged: Dict[str, dict]) -> List[dict]:
    out: List[dict] = []
    for item in merged.values():
        item = dict(item)
        item.pop("_rank", None)
        out.append(item)
    return out


def collect_detected_plugins(findings: Sequence) -> List[dict]:
    merged: Dict[str, dict] = {}
    for f in findings:
        if getattr(f, "category", "") != "plugins":
            continue
        raw = getattr(f, "raw_data", None) or {}
        slug = raw.get("slug") or raw.get("plugin")
        if not slug:
            continue
        merge_component_detection(
            merged,
            slug,
            {
                "slug": slug,
                "version": raw.get("version"),
                "version_confidence": raw.get("version_confidence"),
                "source": raw.get("source") or raw.get("detection_method"),
            },
        )
    return finalize_component_detections(merged)


def collect_detected_themes(findings: Sequence) -> List[dict]:
    """Themes reported by ThemeScanner, shaped for match_scan_findings."""
    merged: Dict[str, dict] = {}
    for f in findings:
        if getattr(f, "category", "") != "information_disclosure":
            continue
        raw = getattr(f, "raw_data", None) or {}
        slug = raw.get("theme")
        if not slug:
            continue
        merge_component_detection(
            merged,
            slug,
            {
                "slug": slug,
                "version": raw.get("version"),
                "version_confidence": raw.get("version_confidence"),
                "source": raw.get("method"),
            },
        )
    themes = finalize_component_detections(merged)
    for theme in themes:
        theme["component_type"] = "theme"
    return themes
