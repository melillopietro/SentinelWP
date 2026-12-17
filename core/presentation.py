"""Presentation helpers shared by the scan page and every report format.

One place decides how a scan is summarised for people, so the web page, the
HTML/PDF/Excel reports and the executive narrative never disagree:

- category labels ("email_security" -> "Email security");
- findings that need action (critical..low) versus observations (info:
  detected technologies, passed checks, scan notes);
- severity counts and the stacked severity bar;
- an action plan built from the findings actually present, not a fixed text;
- scan facts (duration, coverage, WordPress status).
"""
from __future__ import annotations

import re
from datetime import date, datetime
from typing import Iterable, List, Optional

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
ACTION_SEVERITIES = ("critical", "high", "medium", "low")

CATEGORY_LABELS = {
    "vulnerability_intelligence": "Known vulnerabilities",
    "threat_intel": "Known vulnerabilities",
    "plugins": "Plugins",
    "themes": "Themes",
    "core": "WordPress core",
    "encryption": "TLS / encryption",
    "email_security": "Email security",
    "headers": "HTTP headers",
    "security_headers": "HTTP headers",
    "information_disclosure": "Information disclosure",
    "exposure": "Exposed files",
    "enumeration": "User enumeration",
    "rest_api": "REST API",
    "authentication": "Authentication",
    "configuration": "Configuration",
    "compromise_indicator": "Compromise indicators",
    "dns": "DNS",
    "error": "Scanner errors",
    "general": "General",
}


def category_label(category: Optional[str]) -> str:
    key = (category or "general").strip().lower()
    if key in CATEGORY_LABELS:
        return CATEGORY_LABELS[key]
    return key.replace("_", " ").replace("-", " ").capitalize()


def severity_of(finding) -> str:
    sev = getattr(finding, "severity", "info")
    return str(getattr(sev, "value", sev) or "info").lower()


def _status_of(finding) -> str:
    status = getattr(finding, "status", "")
    return str(getattr(status, "value", status) or "").upper()


def _sort_key(finding):
    sev = severity_of(finding)
    rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (rank, -(getattr(finding, "confidence", 0) or 0), (getattr(finding, "title", "") or "").lower())


def split_findings(findings: Optional[Iterable]) -> tuple:
    """(action_items, observations): findings needing work, most severe first,
    and informational ones (technologies, passed checks, scan notes)."""
    items = sorted(findings or [], key=_sort_key)
    actions = [f for f in items if severity_of(f) in ACTION_SEVERITIES and _status_of(f) != "FALSE_POSITIVE"]
    observations = [f for f in items if f not in actions]
    return actions, observations


def severity_counts(findings: Optional[Iterable]) -> dict:
    """Findings per severity. False positives are left out, as from the score
    and the action plan: a scan whose 268 decoy CVEs were dismissed must not
    still show "6 critical, 64 high"."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings or []:
        if _status_of(f) == "FALSE_POSITIVE":
            continue
        sev = severity_of(f)
        if sev in counts:
            counts[sev] += 1
    return counts


def severity_bar(counts: dict) -> list:
    """Segments of a 100%-wide stacked bar: [{severity, count, pct}], only
    severities that occur; pct values are integers that add up to 100."""
    total = sum(counts.get(s, 0) for s in SEVERITY_ORDER)
    if not total:
        return []
    segments, used = [], 0
    present = [s for s in SEVERITY_ORDER if counts.get(s)]
    for i, sev in enumerate(present):
        pct = 100 - used if i == len(present) - 1 else max(1, round(counts[sev] * 100 / total))
        used += pct
        segments.append({"severity": sev, "count": counts[sev], "pct": pct})
    return segments


def _text(f) -> str:
    return f"{getattr(f, 'title', '') or ''} {getattr(f, 'category', '') or ''}".lower()


MISSING_HEADER_PREFIX = "Missing Security Header: "
PLAN_ITEM_LIMIT = 6


def _plan_items(findings: list) -> tuple:
    """Titles for a plan step, with missing security headers folded into
    one line; returns (items, hidden_count) capped at PLAN_ITEM_LIMIT."""
    items, headers = [], []
    for f in findings:
        title = getattr(f, "title", "") or ""
        if title.startswith(MISSING_HEADER_PREFIX):
            headers.append(title[len(MISSING_HEADER_PREFIX):])
        else:
            items.append(title)
    if len(headers) == 1:
        items.append(MISSING_HEADER_PREFIX + headers[0])
    elif headers:
        items.append(f"Add {len(headers)} missing security headers: " + ", ".join(headers))
    hidden = max(0, len(items) - PLAN_ITEM_LIMIT)
    return items[:PLAN_ITEM_LIMIT], hidden


def action_plan(findings: Optional[Iterable]) -> List[dict]:
    """Steps that follow from the findings present, most urgent first.

    Each step: {"key", "title", "window", "detail", "items": [lines],
    "more": count of lines not shown}. Empty
    when nothing needs action.
    """
    details = {
        "urgent": "Critical or actively exploited (CISA KEV) issues.",
        "high": "High-severity weaknesses that are directly exploitable.",
        "software": "Outdated or vulnerable components.",
        "hardening": "Defence-in-depth settings: headers, email authentication, disclosure.",
    }
    steps = [{"key": g["key"], "title": g["title"], "window": g["window"], "detail": details[g["key"]],
              "findings": [f for f in g["findings"]]} for g in findings_by_priority(findings)]
    for step in steps:
        step["count"] = len(step["findings"])
        step["items"], step["more"] = _plan_items(step.pop("findings"))
    return steps


def domain_info(whois_info: Optional[str], today: Optional[date] = None) -> Optional[dict]:
    """{"registrar", "expires", "days_left", "expiring"} parsed from the WHOIS
    summary ("Registrar (Expires: YYYY-MM-DD)"), or None."""
    if not whois_info:
        return None
    text = str(whois_info)
    match = re.search(r"\(Expires:\s*(\d{4}-\d{2}-\d{2})", text)
    registrar = text.split(" (Expires", 1)[0].strip() or None
    info = {"registrar": registrar, "expires": None, "days_left": None, "expiring": False}
    if match:
        try:
            expires = date.fromisoformat(match.group(1))
        except ValueError:
            return info
        days = (expires - (today or date.today())).days
        info.update(expires=match.group(1), days_left=days, expiring=days <= DOMAIN_EXPIRY_WARN_DAYS)
    return info


DOMAIN_EXPIRY_WARN_DAYS = 30


def scan_duration_seconds(scan) -> Optional[float]:
    start, end = getattr(scan, "started_at", None), getattr(scan, "completed_at", None)
    if not start or not end:
        return None
    try:
        a = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        b = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
        return max(0.0, (b - a).total_seconds())
    except ValueError:
        return None


def format_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    if seconds < 60:
        return f"{seconds:.0f} s"
    minutes, secs = divmod(int(round(seconds)), 60)
    return f"{minutes} min {secs:02d} s"


def scan_technologies(scan, findings: Optional[Iterable] = None) -> List[dict]:
    """Technologies TechnologyScanner identified for a scan (stored on the
    scan as JSON; read from its findings for a scan not yet saved)."""
    import json

    stored = getattr(scan, "technologies", None)
    if stored:
        try:
            techs = json.loads(stored) if isinstance(stored, str) else stored
            if isinstance(techs, list):
                return [t for t in techs if isinstance(t, dict) and t.get("name")]
        except (TypeError, ValueError):
            pass
    for f in findings if findings is not None else (getattr(scan, "findings", None) or []):
        techs = _raw(f).get("technologies")
        if isinstance(techs, list) and techs:
            return [t for t in techs if isinstance(t, dict) and t.get("name")]
    return []


def scan_platform(scan, findings: Optional[Iterable] = None) -> Optional[dict]:
    """The CMS, shop or site builder the site runs on, when identified."""
    from scanners.technology_fingerprint import platform

    return platform(scan_technologies(scan, findings))


def platform_label(scan) -> str:
    """"Joomla 3.x", "Magento 1.x"... for a site that is not WordPress; "" when
    the platform was not identified (or the site is WordPress)."""
    from scanners.technology_fingerprint import label

    if getattr(scan, "is_wordpress", None) or getattr(scan, "wordpress_detected", None):
        return ""
    main = scan_platform(scan, findings=[])
    if not main or main.get("name") == "WordPress":
        return ""
    return label(main)


def wordpress_status(scan, coverage_state: str) -> tuple:
    """(headline, detail) for the WordPress tile."""
    if coverage_state == "unreachable":
        return "Unknown", "target unreachable"
    if coverage_state == "challenge":
        return "Unknown", "only a bot-protection challenge page was seen"
    is_wp = getattr(scan, "is_wordpress", None) or getattr(scan, "wordpress_detected", None)
    version = getattr(scan, "wp_version", None) or getattr(scan, "wordpress_version", None)
    if not is_wp:
        from scanners.technology_fingerprint import label

        main = scan_platform(scan)
        if main and main.get("name") != "WordPress":
            return label(main), "not WordPress"
        return "Not detected", ""
    if version and version not in ("Unknown", "Not WordPress"):
        return f"WordPress {version}", getattr(scan, "wp_version_source", None) or ""
    return "WordPress", "version not disclosed"


def scan_summary(scan, findings: Optional[Iterable] = None) -> dict:
    """Everything a page or report needs to describe a scan."""
    from core.scan_coverage import scan_coverage

    findings = list(findings if findings is not None else (getattr(scan, "findings", None) or []))
    coverage = scan_coverage(scan, findings)
    actions, observations = split_findings(findings)
    counts = severity_counts(findings)
    wp_head, wp_detail = wordpress_status(scan, coverage["site_state"])
    tls = None
    for f in findings:
        if getattr(f, "title", "") == "TLS Configuration Summary":
            tls = (getattr(f, "raw_data", None) or {}).get("tls")
    duration = scan_duration_seconds(scan)
    return {
        "coverage": coverage,
        "actions": actions,
        "observations": observations,
        "counts": counts,
        "action_count": sum(counts[s] for s in ACTION_SEVERITIES),
        "bar": severity_bar(counts),
        "plan": action_plan(findings),
        "wp_headline": wp_head,
        "wp_detail": wp_detail,
        "stack": technology_stack(software_inventory(scan, findings), coverage["site_state"]),
        "tls": tls,
        "domain": domain_info(getattr(scan, "whois_info", None)),
        "duration": format_duration(duration),
        "duration_seconds": duration,
    }


def category_bars(breakdown):
    """Category breakdown as a list sorted by contribution, with bar widths."""
    rows = [
        (cat, info) for cat, info in (breakdown or {}).items()
        if (info or {}).get("weighted_score", 0) > 0
    ]
    if not rows:
        return []
    top = max(info["weighted_score"] for _, info in rows) or 1
    rows.sort(key=lambda r: r[1]["weighted_score"], reverse=True)
    return [
        {
            "category": cat,
            "label": category_label(cat),
            "count": info.get("count", 0),
            "max_severity": info.get("max_severity", "info"),
            "pct": max(1, min(100, int(round(info["weighted_score"] * 100 / top)))),
        }
        for cat, info in rows
    ]


def _raw(f) -> dict:
    raw = getattr(f, "raw_data", None)
    return raw if isinstance(raw, dict) else {}


def _version_text(value) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v)
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):
        return ", ".join(p.strip().strip("'\"") for p in text[1:-1].split(",") if p.strip())
    return text


def _wordpress_path(scan, findings) -> Optional[str]:
    """Sub-directory WordPress is installed in ("/blog/"), None at the site root."""
    from urllib.parse import urlparse

    target = urlparse(str(getattr(scan, "target_url", "") or "")).path.rstrip("/")
    for f in findings:
        base = _raw(f).get("base_url")
        if getattr(f, "title", "") == "WordPress CMS Detected" and base:
            path = urlparse(str(base)).path.rstrip("/")
            if path and path != target:
                return path + "/"
            return None
    return None


def software_inventory(scan, findings: Optional[Iterable] = None) -> dict:
    """What the scan learned about the site's software, with known vulnerabilities
    linked to each component.

    {"wordpress": {"detected", "version", "source", "confidence", "status", "latest", "vulns"},
     "themes": [...], "plugins": [{"slug", "version", "confidence", "source", "vulns"}],
     "server", "waf", "email": {"spf", "dmarc"}}
    """
    findings = list(findings if findings is not None else (getattr(scan, "findings", None) or []))
    vulns = {}
    for f in findings:
        raw = _raw(f)
        if raw.get("cve") or raw.get("vulnerability_id") and raw.get("software_type"):
            key = (raw.get("software_type") or "plugin", (raw.get("slug") or raw.get("plugin_slug") or "").lower())
            vulns.setdefault(key, []).append({
                "id": raw.get("cve") or raw.get("vulnerability_id"),
                "severity": severity_of(f),
                "kev": bool(raw.get("kev_listed")),
                "fixed_in": _version_text(raw.get("patched_version")),
                "title": getattr(f, "title", ""),
            })

    version = getattr(scan, "wp_version", None) or getattr(scan, "wordpress_version", None)
    if version in ("Unknown", "Not WordPress"):
        version = None
    is_wp = bool(getattr(scan, "is_wordpress", None) or getattr(scan, "wordpress_detected", None))
    latest = None
    for f in findings:
        raw = _raw(f)
        if raw.get("recommended_version") and raw.get("detected_version"):
            latest = raw.get("recommended_version")
    if not is_wp:
        status = "not detected"
    elif not version:
        status = "version hidden"
    elif latest:
        status = "outdated"
    else:
        status = "version exposed"
    wordpress = {
        "detected": is_wp,
        "version": version,
        "source": getattr(scan, "wp_version_source", None) or getattr(scan, "wordpress_version_source", None),
        "confidence": getattr(scan, "wp_version_confidence", None) or getattr(scan, "wordpress_version_confidence", None),
        "status": status,
        "latest": latest,
        "vulns": vulns.get(("core", "wordpress"), []),
        "path": _wordpress_path(scan, findings) if is_wp else None,
    }

    themes, plugins, seen = [], [], set()
    server, waf, spf, dmarc = None, None, None, None
    for f in findings:
        raw = _raw(f)
        title = getattr(f, "title", "") or ""
        if title.startswith("Theme Identified") or raw.get("theme"):
            slug = raw.get("slug") or raw.get("theme")
            if slug and ("theme", slug) not in seen:
                seen.add(("theme", slug))
                themes.append({"slug": slug, "version": raw.get("version"),
                               "confidence": raw.get("version_confidence"),
                               "source": raw.get("method") or "page source",
                               "vulns": vulns.get(("theme", slug.lower()), [])})
        elif raw.get("type") == "plugin" or title.startswith("Plugin Detected"):
            slug = raw.get("slug")
            if slug and ("plugin", slug) not in seen:
                seen.add(("plugin", slug))
                plugins.append({"slug": slug, "version": raw.get("version"),
                                "confidence": raw.get("version_confidence"),
                                "source": raw.get("source") or raw.get("detection_method"),
                                "vulns": vulns.get(("plugin", slug.lower()), [])})
        elif raw.get("header") == "Server":
            server = raw.get("value")
        elif "wafs" in raw:
            waf = ", ".join(raw.get("wafs") or []) or "none detected"
        elif raw.get("spf_present") is not None:
            spf = raw.get("spf_record") or ("present" if raw.get("spf_present") else "missing")
        elif raw.get("dmarc_present") is not None:
            dmarc = raw.get("policy") or ("present" if raw.get("dmarc_present") else "missing")
    # A vulnerable plugin can be matched without its own "Plugin Detected" finding.
    for (kind, slug), items in vulns.items():
        if kind == "plugin" and slug and ("plugin", slug) not in seen:
            plugins.append({"slug": slug, "version": None, "confidence": None, "source": "vulnerability match",
                            "vulns": items})
    themes.sort(key=lambda t: t["slug"])
    plugins.sort(key=lambda p: (not p["vulns"], p["slug"]))

    # Every technology identified (platform, language, server, CDN), with the
    # support end of its branch when that date has passed.
    from scanners.technology_fingerprint import end_of_life
    from scanners.technology_scanner import eol_severity

    technologies = []
    for t in scan_technologies(scan, findings):
        eol = end_of_life(t)
        technologies.append(dict(t, eol={
            "branch": eol["branch"], "since": eol["eol"].isoformat(),
            "severity": eol_severity(eol["days"]).value,
        } if eol else None))
    for t in technologies:
        # Core CVEs of Joomla / Magento matched from NVD (software_type "core").
        t["vulns"] = vulns.get(("core", str(t.get("name") or "").lower()), []) if t.get("name") != "WordPress" else []
    main = next((t for t in technologies if t.get("category") in ("cms", "ecommerce", "site_builder")), None)
    # Joomla extensions / Magento modules and themes (PlatformProbeScanner).
    from scanners.platform_probe_scanner import platform_extensions

    extensions = [dict(e, vulns=vulns.get(("extension", str(e["name"]).lower()), []))
                  for e in platform_extensions(findings)]
    return {"wordpress": wordpress, "themes": themes, "plugins": plugins,
            "server": server, "waf": waf, "email": {"spf": spf, "dmarc": dmarc},
            "technologies": technologies, "extensions": extensions,
            "platform": main if main and main.get("name") != "WordPress" else None}


def technology_rows(inventory: dict) -> List[dict]:
    """Rows for the reports' technology table: every identified technology but
    WordPress (which has its own core row), platform first, then the Joomla /
    Magento extensions.
    {"kind", "name", "version", "source", "status", "vulns"}."""
    rows = []
    for t in inventory.get("technologies") or []:
        if t.get("name") == "WordPress":
            continue
        eol = t.get("eol")
        rows.append({
            "kind": t.get("category_label") or "Technology",
            "name": t.get("name"),
            "version": t.get("version") or "not published",
            "source": (t.get("evidence") or ["-"])[0],
            "status": f"end of life since {eol['since'][:7]}" if eol else "supported or unknown",
            "eol": bool(eol),
            "vulns": t.get("vulns") or [],
        })
    for e in inventory.get("extensions") or []:
        rows.append({
            "kind": f"{e['platform']} {e.get('type') or 'extension'}",
            "name": e["name"],
            "version": e.get("version") or "not published",
            "source": e.get("source") or "-",
            "status": "known vulnerabilities (NVD)" if e.get("vulns") else "no known CVE in NVD",
            "eol": False,
            "vulns": e.get("vulns") or [],
        })
    return rows


def technology_stack(inventory: dict, coverage_state: str = "complete") -> dict:
    """The site's technology stack for "What we verified":
    {"main": "Joomla 3.10.11", "notes": ["CMS", "end of life since 2023-08", "12 known vulnerabilities"],
     "others": ["PHP 5.6.40 (end of life)", "Apache", "Cloudflare"], "text": "...", "wordpress": bool}."""
    if coverage_state == "unreachable":
        return {"main": "Unknown", "notes": ["target unreachable"], "others": [],
                "text": "unknown (target unreachable)", "wordpress": False}
    if coverage_state == "challenge":
        return {"main": "Unknown", "notes": ["bot-protection challenge page"], "others": [],
                "text": "unknown (the site answered with a bot-protection challenge page)", "wordpress": False}
    wp = inventory.get("wordpress") or {}
    main, notes = None, []
    blog = None
    if wp.get("detected") and inventory.get("platform"):
        # Two platforms: the homepage's (a Magento shop) and WordPress in a
        # sub-directory (a blog at /blog/). The site is described by the first.
        blog = f"WordPress {wp['version']}" if wp.get("version") else "WordPress"
        blog += f" at {wp['path']}" if wp.get("path") else ""
        if wp.get("vulns"):
            blog += f" ({len(wp['vulns'])} known vulnerabilit{'y' if len(wp['vulns']) == 1 else 'ies'})"
    if wp.get("detected") and not blog:
        main = f"WordPress {wp['version']}" if wp.get("version") else "WordPress"
        notes.append("CMS")
        if not wp.get("version"):
            notes.append("version hidden")
        elif wp.get("status") == "outdated":
            notes.append(f"outdated, latest {wp['latest']}" if wp.get("latest") else "outdated")
        if wp.get("vulns"):
            notes.append(f"{len(wp['vulns'])} known vulnerabilit{'y' if len(wp['vulns']) == 1 else 'ies'}")
    elif inventory.get("platform"):
        pf = inventory["platform"]
        main = f"{pf['name']} {pf['version']}" if pf.get("version") else pf["name"]
        notes.append(pf.get("category_label") or "platform")
        if pf.get("eol"):
            notes.append(f"end of life since {pf['eol']['since'][:7]}")
        if pf.get("vulns"):
            notes.append(f"{len(pf['vulns'])} known vulnerabilit{'y' if len(pf['vulns']) == 1 else 'ies'}")
    main_name = (inventory.get("platform") or {}).get("name")
    others = [blog] if blog else []
    for t in inventory.get("technologies") or []:
        if t.get("name") in ("WordPress", main_name):
            continue
        text = f"{t['name']} {t['version']}" if t.get("version") else t["name"]
        others.append(text + (" (end of life)" if t.get("eol") else ""))
    if not main and not others:
        return {"main": "Not WordPress", "notes": ["platform not identified"], "others": [],
                "text": "Not WordPress (platform not identified)", "wordpress": False}
    head = (main or "") + (f" ({', '.join(notes)})" if notes else "")
    text = " · ".join(x for x in [head] + others if x)
    return {"main": main or others[0], "notes": notes, "others": others if main else others[1:], "text": text,
            "wordpress": bool(wp.get("detected"))}


def report_title(inventory: dict) -> str:
    """'WordPress Security Assessment', or 'Website Security Assessment' when the
    site runs another platform (with or without WordPress in a sub-directory)."""
    wp_site = (inventory.get("wordpress") or {}).get("detected") and not inventory.get("platform")
    return "WordPress Security Assessment" if wp_site or not inventory.get("technologies") \
        else "Website Security Assessment"


INVENTORY_SECTION = "Technology stack and software inventory"


def verified_facts(inventory: dict, summary: dict, coverage_label: str, mode: str) -> list:
    """The "What we verified" table of the HTML and PDF reports, as plain text:
    [(label, text, warn)]. Each format escapes the text and styles `warn` rows."""
    state = summary["coverage"].get("site_state", summary["coverage"]["state"])
    wp = inventory["wordpress"]
    stack = technology_stack(inventory, state)["text"]
    if not (wp["detected"] or state in ("unreachable", "challenge") or not inventory.get("technologies")):
        stack += " — not WordPress"
    facts = [("Technology stack", stack, False)]
    if wp["detected"] or not inventory.get("platform"):
        facts.append(("Themes / plugins", f"{len(inventory['themes'])} theme(s), "
                                          f"{len(inventory['plugins'])} plugin(s) identified", False))
    tls = summary.get("tls")
    if tls:
        facts.append(("TLS", f"{tls.get('protocol') or 'TLS'}, certificate valid until {tls.get('not_after') or '-'}",
                      False))
    dom = summary.get("domain")
    if dom and dom.get("expires"):
        days = dom["days_left"]
        when = "expired" if days < 0 else "today" if days == 0 else "tomorrow" if days == 1 else f"in {days} days"
        text = f"expires {dom['expires']} ({when})"
        facts.append(("Domain", f"{text} — renew now" if dom["expiring"] else text, bool(dom["expiring"])))
    email = inventory["email"]
    if email.get("spf") or email.get("dmarc"):
        facts.append(("Email", f"SPF {'present' if email.get('spf') else 'missing'}, DMARC policy "
                               f"{email.get('dmarc') or 'missing'}", False))
    facts.append(("Coverage", f"{coverage_label} ({mode} mode, {summary['duration']})", False))
    return facts


PRIORITY_LABELS = {
    "urgent": ("P1", "Fix now", "within 48 hours"),
    "high": ("P2", "Fix this week", "within 7 days"),
    "software": ("P3", "Update software", "within 14 days"),
    "hardening": ("P4", "Harden the configuration", "within 30 days"),
}


def findings_by_priority(findings: Optional[Iterable]) -> List[dict]:
    """Findings to fix grouped by priority (same rules as the action plan),
    each group with its findings in full: [{"key", "code", "title", "window", "findings"}]."""
    actions, _ = split_findings(findings)
    raw = lambda f: getattr(f, "raw_data", None) or {}  # noqa: E731
    groups = {"urgent": [], "high": [], "software": [], "hardening": []}
    for f in actions:
        if severity_of(f) == "critical" or raw(f).get("kev_listed") or getattr(f, "kev", False):
            groups["urgent"].append(f)
        elif severity_of(f) == "high":
            groups["high"].append(f)
        elif any(k in _text(f) for k in ("outdated", "vulnerab", "plugin", "theme", "version", "core branch",
                                          "end-of-life", "timthumb", "database update")):
            groups["software"].append(f)
        else:
            groups["hardening"].append(f)
    out = []
    for key, items in groups.items():
        if items:
            code, title, window = PRIORITY_LABELS[key]
            out.append({"key": key, "code": code, "title": title, "window": window, "findings": items})
    return out


def category_table(findings: Optional[Iterable], breakdown: Optional[dict] = None) -> List[dict]:
    """Per category: findings to fix, observations, highest severity and share of the risk score."""
    rows = {}
    for f in findings or []:
        if _status_of(f) == "FALSE_POSITIVE":
            continue  # dismissed: neither to fix nor an observation
        cat = getattr(f, "category", None) or "general"
        row = rows.setdefault(cat, {"category": cat, "label": category_label(cat), "to_fix": 0,
                                    "observations": 0, "max_severity": "info", "share": 0})
        sev = severity_of(f)
        if sev in ACTION_SEVERITIES:
            row["to_fix"] += 1
        else:
            row["observations"] += 1
        if SEVERITY_ORDER.index(sev if sev in SEVERITY_ORDER else "info") < SEVERITY_ORDER.index(row["max_severity"]):
            row["max_severity"] = sev
    total = sum((info or {}).get("weighted_score", 0) for info in (breakdown or {}).values()) or 0
    for cat, info in (breakdown or {}).items():
        if cat in rows and total:
            rows[cat]["share"] = int(round(100 * info.get("weighted_score", 0) / total))
    return sorted(rows.values(), key=lambda r: (-r["share"], -r["to_fix"], r["label"]))


_RANGE_DUMP = re.compile(r"\s*\(range:\s*\[\{.*?\}\]\)", re.DOTALL)
_JSON_LIST = re.compile(r"\[\s*((?:\"[^\"\[\]]*\"\s*,?\s*)+)\]")


def tidy_text(text) -> str:
    """Readable finding text: findings stored before the version-text fix carry raw
    JSON (``(range: [{...}])``, ``Patched in: ["7.1.2"]``); render them as prose."""
    out = _RANGE_DUMP.sub("", str(text or ""))
    out = _JSON_LIST.sub(lambda m: ", ".join(re.findall(r"\"([^\"]*)\"", m.group(1))), out)
    return out.replace("Patched in:", "Fixed in").replace("Update to patched version:", "Update to version")
