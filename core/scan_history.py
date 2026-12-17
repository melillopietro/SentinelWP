"""How an asset's security posture changed across its scans.

A finding is one record shared by every scan that observed it (deduplicated
by fingerprint); what each scan saw is in finding_observations, one row per
(finding, scan) with the severity of that observation. The history compares
the current scan with the asset's first and previous completed scans:
score and grade change, issues resolved since the first scan, new issues and
the ones still open.

Scans that could not reach the target (grade N/A) are listed but never used
as a comparison point: they observed nothing.
"""
from __future__ import annotations

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

ACTION_SEVERITIES = ("critical", "high", "medium", "low")
MAX_POINTS = 12


def _sev(value) -> str:
    return str(getattr(value, "value", value) or "info").lower()


def _status(scan) -> str:
    return str(getattr(getattr(scan, "status", None), "value", getattr(scan, "status", "")) or "").lower()


def _graded(scan) -> bool:
    return getattr(scan, "score", None) is not None and (getattr(scan, "grade", None) or "N/A") != "N/A"


def _observed(scan_id: str, tenant_id: str) -> dict:
    """{finding_id: severity} of everything a scan observed."""
    from core import repository

    return {obs.finding_id: _sev(getattr(obs, "severity", "info"))
            for obs in repository.get_observations_for_scan(scan_id, tenant_id=tenant_id) or []}


def _issues(observed: dict) -> dict:
    return {fid: sev for fid, sev in observed.items() if sev in ACTION_SEVERITIES}


def _coverage_state(scan) -> str:
    try:
        from core.scan_coverage import scan_coverage
        return scan_coverage(scan)["state"]
    except Exception:  # unknown coverage: do not claim fixes
        return "unknown"


def _issue_key(title: str) -> str:
    """'DMARC Configured (Policy: NONE)' and '... (Policy: QUARANTINE)' are one issue, as are
    'WordPress Version Exposed: 5.2.20' and '...: 6.0'; 'Missing Security Header: CSP' and
    '...: X-Frame-Options' are not."""
    key = (title or "").split(" (", 1)[0].strip()
    head, sep, tail = key.rpartition(": ")
    if sep and re.fullmatch(r"v?[\d.]+", tail.strip()):
        key = head
    return key.lower()


def _titles(finding_ids, tenant_id: str, known: dict) -> list:
    from core import repository

    out = []
    for fid in finding_ids:
        title = known.get(fid)
        if title is None:
            finding = repository.get_finding(fid, tenant_id=tenant_id)
            title = getattr(finding, "title", None) if finding else None
        if title:
            out.append(title)
    return sorted(set(out))


def build_history(scan) -> Optional[dict]:
    """History of the scan's asset up to this scan, or None when unavailable.

    {"points": [{"id", "date", "mode", "score", "grade", "current"}],
     "count", "first", "previous", "score_change_first", "score_change_previous",
     "resolved", "new", "changed", "reclassified", "persisting", "open_now",
     "compared_mode", "baseline"}

    first/previous are the earliest and latest graded scans before this one,
    of the same mode when there is one.
    """
    asset_id = getattr(scan, "asset_id", None)
    tenant_id = getattr(scan, "tenant_id", None) or "default-tenant"
    started = str(getattr(scan, "started_at", "") or "")
    if not asset_id or not getattr(scan, "id", None):
        return None
    try:
        from core import repository

        scans = repository.list_scans(
            limit=500, filters={"tenant_id": tenant_id, "asset_id": asset_id, "status": "completed"}
        ) or []
        scans = [s for s in scans if str(getattr(s, "started_at", "") or "") <= started or s.id == scan.id]
        if not any(s.id == scan.id for s in scans) and _status(scan) == "completed":
            scans.append(scan)
        scans.sort(key=lambda s: str(getattr(s, "started_at", "") or ""))

        graded = [s for s in scans if _graded(s)]
        current_graded = _graded(scan)
        earlier = [s for s in graded if s.id != scan.id]
        # Compare like with like: active checks find issues a passive scan cannot see.
        same_mode = [s for s in earlier if (s.scan_mode or "") == (scan.scan_mode or "")]
        compare = same_mode or earlier
        first = compare[0] if compare else None
        previous = compare[-1] if compare else None

        known_titles = {f.id: f.title for f in (getattr(scan, "findings", None) or []) if getattr(f, "id", None)}
        current_all = _observed(scan.id, tenant_id) if current_graded else {}
        current_issues = _issues(current_all)
        resolved, new, changed, reclassified, persisting = [], [], [], [], 0
        if first is not None and current_graded:
            first_issues = _issues(_observed(first.id, tenant_id))
            prev_issues = _issues(_observed(previous.id, tenant_id)) if previous.id != first.id else first_issues
            gone = [f for f in first_issues if f not in current_issues]
            # Still observed, now as information: the check was reclassified, not fixed.
            reclassified = _titles([f for f in gone if f in current_all], tenant_id, known_titles)
            resolved = _titles([f for f in gone if f not in current_all], tenant_id, known_titles)
            new = _titles([f for f in current_issues if f not in prev_issues], tenant_id, known_titles)
            # Same issue under a new title (e.g. DMARC policy none -> quarantine): changed, not fixed.
            current_titles = _titles(list(current_issues), tenant_id, known_titles)
            for before in list(resolved):
                after = next((t for t in current_titles if t != before and _issue_key(t) == _issue_key(before)), None)
                if after:
                    changed.append({"before": before, "after": after})
                    resolved.remove(before)
                    if after in new:
                        new.remove(after)
            persisting = sum(1 for f in current_issues if f in first_issues)

        points = []
        for s in scans[-MAX_POINTS:]:
            points.append({
                "id": s.id,
                "date": str(getattr(s, "started_at", "") or "")[:16].replace("T", " "),
                "mode": getattr(s, "scan_mode", "") or "",
                "score": getattr(s, "score", None) if _graded(s) else None,
                "grade": getattr(s, "grade", None) or "N/A",
                "current": s.id == scan.id,
            })

        def change(other):
            if other is None or not current_graded:
                return None
            return round(float(scan.score) - float(other.score), 1)

        def ref(s):
            if s is None:
                return None
            return {"id": s.id, "date": str(s.started_at or "")[:10], "score": s.score, "grade": s.grade}

        return {
            "points": points,
            "count": len(scans),
            "first": ref(first),
            "previous": ref(previous),
            "score_change_first": change(first),
            "score_change_previous": change(previous),
            "resolved": resolved,
            "new": new,
            "changed": changed,
            "reclassified": reclassified,
            "compared_mode": (first.scan_mode if first is not None else None),
            # A partial scan did not run every check: "not seen" is not "fixed".
            "resolution_confirmed": _coverage_state(scan) == "complete",
            "persisting": persisting,
            "open_now": len(current_issues),
            "baseline": first is None,
        }
    except Exception as exc:  # a report without history is still a report
        logger.warning("Scan history unavailable for %s: %s", getattr(scan, "id", "?"), exc)
        return None


def trend_label(change: Optional[float]) -> str:
    """'improved by 16.4 points' / 'worsened by 3 points' / 'unchanged' (lower score is better)."""
    if change is None:
        return ""
    if abs(change) < 0.05:
        return "unchanged"
    word = "improved" if change < 0 else "worsened"
    return f"{word} by {abs(change):g} point{'s' if abs(change) != 1 else ''}"


def sparkline(points, width: int = 320, height: int = 72, pad: int = 8) -> dict:
    """SVG coordinates for the score trend (y: 0 at the bottom, 100 at the top).

    {"path": "x,y x,y ...", "dots": [{"x", "y", "grade", "score", "date", "current"}], "bands": [...]}
    Ungraded (N/A) scans keep their slot on the x axis but get no dot.
    """
    n = len(points or [])
    if not n:
        return {"path": "", "dots": [], "bands": [], "width": width, "height": height}
    inner_w, inner_h = width - 2 * pad, height - 2 * pad

    def y_of(score):
        return round(pad + inner_h * (1 - min(100.0, max(0.0, float(score))) / 100.0), 1)

    dots = []
    for i, p in enumerate(points):
        x = round(pad + (inner_w * (i + 0.5) / n), 1)
        if p.get("score") is None:
            continue
        dots.append({"x": x, "y": y_of(p["score"]), "grade": p.get("grade"), "score": p["score"],
                     "date": p.get("date"), "current": p.get("current"),
                     "tone": str(p.get("grade") or "")[:1].lower() or "na"})
    bands = [{"y": y_of(hi), "h": round(inner_h * (hi - lo) / 100.0, 1), "tone": tone}
             for lo, hi, tone in ((0, 25, "a"), (25, 45, "b"), (45, 65, "c"), (65, 85, "d"), (85, 100, "f"))]
    return {"path": " ".join(f"{d['x']},{d['y']}" for d in dots), "dots": dots, "bands": bands,
            "width": width, "height": height, "pad": pad}
