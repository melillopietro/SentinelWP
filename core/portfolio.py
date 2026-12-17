"""Portfolio view for the dashboard: one entry per site (its latest completed
scan, score trend and issues to fix) and the portfolio score over time.

A site is an asset, or the target host for scans without an asset. Scans that
could not reach the target (grade N/A) are shown as such and never change a
site's score or the portfolio average.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from core.presentation import platform_label

logger = logging.getLogger(__name__)

ACTION_SEVERITIES = ("critical", "high", "medium", "low")
SPARK_POINTS = 10
TREND_POINTS = 24


def _status(scan) -> str:
    return str(getattr(getattr(scan, "status", None), "value", getattr(scan, "status", "")) or "").lower()


def _graded(scan) -> bool:
    return getattr(scan, "score", None) is not None and (getattr(scan, "grade", None) or "N/A") != "N/A"


def _host(url: str) -> str:
    host = (urlparse(url or "").hostname or url or "").lower()
    return host[4:] if host.startswith("www.") else host


def grade_tone(grade) -> str:
    """CSS tone for a grade: a, b, c, d, f or na."""
    letter = str(grade or "").strip()[:1].lower()
    if letter in ("a", "b", "c", "d"):
        return letter
    return "f" if letter in ("e", "f") else "na"


def time_ago(value, now: Optional[datetime] = None) -> str:
    """'5 min ago', '3 h ago', '2 days ago' for an ISO timestamp (UTC when naive)."""
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return ""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    seconds = max(0, int(((now or datetime.now(timezone.utc)) - ts).total_seconds()))
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    if seconds < 86400:
        return f"{seconds // 3600} h ago"
    days = seconds // 86400
    return "1 day ago" if days == 1 else f"{days} days ago"


def area_chart(values, width: int = 600, height: int = 140, pad: int = 6) -> dict:
    """SVG line and area paths for scores 0-100 (lower is better, drawn lower)."""
    values = [v for v in values if v is not None]
    if not values:
        return {"line": "", "area": "", "last": None, "width": width, "height": height}
    n = len(values)
    inner_w, inner_h = width - 2 * pad, height - 2 * pad
    pts = []
    for i, v in enumerate(values):
        x = pad + (inner_w * i / (n - 1) if n > 1 else inner_w / 2)
        y = pad + inner_h * (1 - min(100.0, max(0.0, float(v))) / 100.0)
        pts.append((round(x, 1), round(y, 1)))
    line = " ".join(f"{x},{y}" for x, y in pts)
    base = height - pad
    area = f"M{pts[0][0]},{base} " + " ".join(f"L{x},{y}" for x, y in pts) + f" L{pts[-1][0]},{base} Z"
    return {"line": line, "area": area, "last": {"x": pts[-1][0], "y": pts[-1][1]},
            "width": width, "height": height}


def _issue_counts(scan_id: str, tenant_id: str) -> dict:
    from core import repository

    counts = {s: 0 for s in ACTION_SEVERITIES}
    try:
        # Findings dismissed since the scan no longer count (same rule as the scan page).
        dismissed = {f.id for f in repository.get_findings_for_scan(scan_id, tenant_id=tenant_id) or []
                     if str(getattr(f.status, "value", f.status) or "").upper() == "FALSE_POSITIVE"}
        for obs in repository.get_observations_for_scan(scan_id, tenant_id=tenant_id) or []:
            if getattr(obs, "finding_id", None) in dismissed:
                continue
            sev = str(getattr(getattr(obs, "severity", None), "value", getattr(obs, "severity", "")) or "").lower()
            if sev in counts:
                counts[sev] += 1
    except Exception as exc:  # counts are decoration: never break the dashboard
        logger.debug("Issue counts unavailable for %s: %s", scan_id, exc)
    return counts


def portfolio_overview(scans, assets=(), tenant_id: str = "default-tenant", now: Optional[datetime] = None) -> dict:
    """{"sites": [...], "score", "grade", "tone", "trend", "chart", "change", "to_fix",
        "critical_high", "sites_count", "attention", "last_scan"}

    scans: the tenant's scans (any order); assets: the tenant's assets (names).
    """
    from core.risk_engine import _get_grade as grade_for_score

    names = {}
    for a in assets or ():
        names[a.id] = getattr(a, "display_name", None) or getattr(a, "hostname", None) or getattr(a, "canonical_url", "")
    asset_of_host = {}
    for a in assets or ():
        for url in (getattr(a, "canonical_url", None), getattr(a, "hostname", None)):
            if url:
                asset_of_host[_host(url if "://" in str(url) else f"https://{url}")] = a.id

    completed = sorted((s for s in scans or () if _status(s) == "completed"),
                       key=lambda s: str(getattr(s, "started_at", "") or ""))

    def site_key(s):
        aid = getattr(s, "asset_id", None) or asset_of_host.get(_host(getattr(s, "target_url", "")))
        return aid or _host(getattr(s, "target_url", ""))

    by_site = {}
    latest_score, trend = {}, []
    for s in completed:
        key = site_key(s)
        by_site.setdefault(key, []).append(s)
        if _graded(s):
            latest_score[key] = float(s.score)
            trend.append({"date": str(s.started_at or "")[:16].replace("T", " "),
                          "score": round(sum(latest_score.values()) / len(latest_score), 1)})

    sites = []
    for key, site_scans in by_site.items():
        latest = site_scans[-1]
        graded = [s for s in site_scans if _graded(s)]
        last_graded = graded[-1] if graded else None
        # Compare like with like: an active scan finds issues a passive one cannot see.
        earlier = graded[:-1]
        same_mode = [s for s in earlier if last_graded is not None and s.scan_mode == last_graded.scan_mode]
        prev_graded = same_mode[-1] if same_mode else None
        first_graded = same_mode[0] if same_mode else None
        change = (round(float(last_graded.score) - float(prev_graded.score), 1)
                  if last_graded is not None and prev_graded is not None else None)
        first_change = (round(float(last_graded.score) - float(first_graded.score), 1)
                        if first_graded is not None else None)
        reachable = _graded(latest)
        # An unreachable site keeps the issues its last graded scan found (still open, unverified).
        counts = (_issue_counts(last_graded.id, tenant_id) if last_graded is not None
                  else {s: 0 for s in ACTION_SEVERITIES})
        to_fix = sum(counts.values())
        wp = getattr(latest, "wp_version", None) if reachable else None
        sites.append({
            "key": key,
            "asset_id": key if key in names else getattr(latest, "asset_id", None),
            "name": names.get(key) or _host(latest.target_url),
            "url": latest.target_url,
            "scan_id": latest.id,
            "grade": latest.grade or "N/A",
            "tone": grade_tone(latest.grade) if reachable else "na",
            "score": float(latest.score) if reachable else None,
            "last_score": float(last_graded.score) if last_graded is not None else None,
            "last_grade": last_graded.grade if last_graded is not None else None,
            "reachable": reachable,
            "mode": getattr(latest, "scan_mode", "") or "",
            "when": time_ago(latest.started_at, now),
            "date": str(latest.started_at or "")[:16].replace("T", " "),
            "change": change,
            "first_change": first_change,
            "compared_mode": first_graded.scan_mode if first_graded is not None else None,
            "scans": len(site_scans),
            "spark": area_chart([float(s.score) for s in graded[-SPARK_POINTS:]], 160, 44, 4),
            "counts": counts,
            "to_fix": to_fix,
            "bar": [{"severity": s, "pct": round(100 * counts[s] / to_fix)} for s in ACTION_SEVERITIES
                    if to_fix and counts[s]],
            "wordpress": (f"WordPress {wp}" if wp and wp not in ("Unknown", "Not WordPress")
                          else "WordPress" if getattr(latest, "is_wordpress", False) else
                          ("Unknown" if not reachable else (platform_label(latest) or "Not WordPress"))),
        })
    # Worst first; sites that could not be assessed last.
    sites.sort(key=lambda x: (x["score"] is None, -(x["score"] or 0)))

    score = round(sum(latest_score.values()) / len(latest_score), 1) if latest_score else None
    first = trend[0]["score"] if trend else None
    points = trend[-TREND_POINTS:]
    return {
        "sites": sites,
        "sites_count": len(sites),
        "score": score,
        "grade": grade_for_score(score) if score is not None else "N/A",
        "tone": grade_tone(grade_for_score(score)) if score is not None else "na",
        "change": round(score - first, 1) if score is not None and first is not None and len(trend) > 1 else None,
        "trend": points,
        "chart": area_chart([p["score"] for p in points], 600, 150, 8),
        "to_fix": sum(s["to_fix"] for s in sites),
        "critical_high": sum(s["counts"]["critical"] + s["counts"]["high"] for s in sites),
        "attention": sum(1 for s in sites if not s["reachable"] or s["counts"]["critical"] or s["counts"]["high"]),
        "unreachable": sum(1 for s in sites if not s["reachable"]),
        "last_scan": time_ago(completed[-1].started_at, now) if completed else "",
    }
