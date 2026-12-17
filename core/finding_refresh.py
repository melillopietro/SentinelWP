"""Refresh a stored finding when a scan observes it again.

A finding is matched across scans by fingerprint. Its lifecycle (status,
history, SLA, assignment, triage) belongs to the platform and is kept; what
the scanner reports (description, severity, confidence, evidence) describes
the site *now* and is taken from the latest observation. Without this the
findings list keeps showing the first observation's text and severity while
the scan score is computed from the new one.
"""
from __future__ import annotations

_SCANNER_FIELDS = (
    "title", "description", "severity", "confidence", "remediation", "reference",
    "cve_id", "cvss_score", "cvss_vector", "epss_score", "kev",
)


def refresh_from_observation(existing, observed, *, asset_criticality: str = "medium",
                             asset_internet_facing: bool = True) -> bool:
    """Copy scanner-owned fields from ``observed`` onto ``existing``.

    raw_data is replaced by the new one (keeping the first source_scanner).
    The priority is recomputed when severity or exploit data changed.
    Returns True when the severity changed.
    """
    old_severity = getattr(existing, "severity", None)
    old_priority_inputs = tuple(getattr(existing, k, None) for k in ("severity", "cvss_score", "epss_score", "kev"))
    for name in _SCANNER_FIELDS:
        if not hasattr(observed, name) or not hasattr(existing, name):
            continue
        value = getattr(observed, name)
        if value in (None, "") and name not in ("severity", "confidence"):
            continue  # an empty field in the new observation does not erase evidence
        setattr(existing, name, value)

    new_raw = dict(getattr(observed, "raw_data", None) or {})
    old_raw = getattr(existing, "raw_data", None) or {}
    if isinstance(old_raw, dict) and old_raw.get("source_scanner"):
        new_raw.setdefault("source_scanner", old_raw["source_scanner"])
    existing.raw_data = new_raw

    new_priority_inputs = tuple(getattr(existing, k, None) for k in ("severity", "cvss_score", "epss_score", "kev"))
    if new_priority_inputs != old_priority_inputs:
        from core.prioritization import calculate_priority_score

        score, band = calculate_priority_score(
            severity=existing.severity,
            cvss_score=getattr(existing, "cvss_score", None),
            epss_score=getattr(existing, "epss_score", None),
            kev=getattr(existing, "kev", False),
            asset_criticality=asset_criticality,
            asset_internet_facing=asset_internet_facing,
            ransomware_relevance=(getattr(existing, "ransomware_relevance", None)
                                  or getattr(existing, "known_ransomware_campaign_use", None)),
        )
        existing.priority_score = score
        existing.priority_band = band
    return old_severity != getattr(existing, "severity", None)
