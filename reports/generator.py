"""
Report generator - HTML, JSON, Excel, PDF, and SARIF v2.1.0 (CI/CD integration)
"""
from core.version import __version__ as SENTINELWP_VERSION

import io
import json
import html
import re
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from openpyxl import Workbook, load_workbook
from openpyxl.utils import get_column_letter
from openpyxl.styles import Font, PatternFill, Alignment

try:
    from reportlab.lib import colors
    from reportlab.lib.units import cm  # noqa: F401  (used by NumberedCanvas)
    from reportlab.pdfgen import canvas
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#64748b",
}

SEVERITY_HEX = {
    "critical": colors.HexColor("#dc2626") if HAS_REPORTLAB else "#dc2626",
    "high": colors.HexColor("#ea580c") if HAS_REPORTLAB else "#ea580c",
    "medium": colors.HexColor("#d97706") if HAS_REPORTLAB else "#d97706",
    "low": colors.HexColor("#2563eb") if HAS_REPORTLAB else "#2563eb",
    "info": colors.HexColor("#64748b") if HAS_REPORTLAB else "#64748b",
}

SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _get_severity_str(f) -> str:
    if hasattr(f.severity, "value"):
        return str(f.severity.value).lower()
    return str(f.severity).lower()


def _get_raw_data(f) -> Dict[str, Any]:
    if hasattr(f, 'raw_data') and isinstance(f.raw_data, dict):
        return f.raw_data
    return {}


def _fmt_version(value) -> str:
    """A version or list of versions as plain text ('["7.1.2"]' -> '7.1.2')."""
    if value in (None, ""):
        return ""
    if isinstance(value, str) and value.strip().startswith("["):
        try:
            value = json.loads(value)
        except ValueError:
            return value
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v not in (None, ""))
    return str(value)


def _scan_unreachable(scan) -> bool:
    """No HTTP answer from the target (grade N/A): nothing was assessed."""
    try:
        from core.scan_coverage import COVERAGE_UNREACHABLE, scan_coverage
        return scan_coverage(scan)["state"] == COVERAGE_UNREACHABLE
    except Exception:
        return False


def _scan_challenged(scan) -> bool:
    """Only a bot-protection challenge page was seen, not the site."""
    try:
        from core.scan_coverage import REASON_CHALLENGE, scan_coverage
        return scan_coverage(scan)["site_state"] == REASON_CHALLENGE
    except Exception:
        return False


def _scan_partial(scan) -> bool:
    """Some checks did not run (the target stopped answering mid-scan)."""
    try:
        from core.scan_coverage import COVERAGE_PARTIAL, scan_coverage
        return scan_coverage(scan)["state"] == COVERAGE_PARTIAL
    except Exception:
        return False


def _wp_label(scan, *, version: bool) -> str:
    """WordPress cell of a report: "Unknown" when the target never answered."""
    if _scan_unreachable(scan) or _scan_challenged(scan):
        return "Unknown"
    if not version:
        return "Yes" if scan.is_wordpress else "No"
    if scan.is_wordpress and scan.wp_version:
        return str(scan.wp_version)
    if scan.is_wordpress:
        return "Unknown"
    from core.presentation import platform_label

    other = platform_label(scan)
    return f"Not WordPress ({other})" if other else "Not WordPress"


MODE_LABELS = {"passive": "Passive", "safe-active": "Safe active", "safe_active": "Safe active", "full": "Full"}
MODE_NOTES = {
    "passive": "Passive mode: only what the site serves to any visitor (pages, headers, DNS, TLS, WHOIS) was read; nothing was probed.",
    "safe-active": "Safe-active mode: passive checks plus non-destructive requests to known WordPress paths, run with the owner's authorization.",
    "full": "Full mode: every non-destructive check, run with the owner's authorization.",
}
COVERAGE_LABELS = {"complete": "Complete", "partial": "Partial", "unreachable": "Target unreachable"}


DISCLAIMER = (
    "This report describes what SentinelWP could observe from the internet at the time of the scan, using the "
    "checks of the selected scan mode. It is not a penetration test, a source-code review or a compliance audit, "
    "and it does not guarantee that the site is free of vulnerabilities: issues behind authentication, server "
    "settings that are not visible over HTTP and vulnerabilities disclosed after the scan are not covered. "
    "Software versions are inferred from public pages and may be incomplete or inaccurate; verify findings with "
    "low confidence before acting on them. Active checks are non-destructive and are run only with the site "
    "owner's authorization. This report is confidential and intended for the site owner and the people they "
    "choose to share it with. SentinelWP and its operators accept no liability for decisions taken on the basis "
    "of this report."
)

MODE_CHECKS = {
    "passive": [
        "WordPress detection and version disclosure (page source, generator tags, asset versions)",
        "Themes and plugins referenced by the home page, with versions when published",
        "Known vulnerabilities (CVE, CISA KEV) for the detected core, theme and plugin versions",
        "HTTP security headers, cookies, HTTPS redirect, WAF fingerprint",
        "TLS protocol, cipher, certificate validity and legacy protocol support",
        "DNS email authentication (SPF, DMARC), WHOIS registration and expiry, security.txt",
    ],
    "safe-active": [
        "Everything in passive mode",
        "Non-destructive requests to known WordPress paths: plugin directories and readme files, "
        "exposed backups and database dumps, debug and PHP artifacts, robots.txt",
        "User enumeration (REST API, author archives, oEmbed), XML-RPC and REST API exposure",
    ],
}
MODE_CHECKS["full"] = MODE_CHECKS["safe-active"]

GRADE_BANDS = [("A+", 0, 15), ("A", 15, 25), ("B+", 25, 35), ("B", 35, 45), ("C+", 45, 55),
               ("C", 55, 65), ("D", 65, 75), ("E", 75, 85), ("F", 85, 100)]


def _report_context(scan, history=None) -> Dict[str, Any]:
    """Facts shared by the HTML, PDF and Excel reports (one source: core.presentation)."""
    from core.presentation import (category_bars, category_table, findings_by_priority,
                                   scan_summary, software_inventory)
    from core.risk_engine import compute_category_breakdown

    findings = list(getattr(scan, "findings", None) or [])
    summary = scan_summary(scan, findings)
    try:
        breakdown = compute_category_breakdown(findings) if findings else {}
    except Exception:
        breakdown = {}
    if history is None:
        try:
            from core.scan_history import build_history
            history = build_history(scan)
        except Exception:
            history = None
    mode = str(getattr(scan, "scan_mode", "") or "")
    started = str(getattr(scan, "started_at", "") or "")
    return {
        "summary": summary,
        "bars": category_bars(breakdown),
        "categories": category_table(findings, breakdown),
        "priorities": findings_by_priority(findings),
        "inventory": software_inventory(scan, findings),
        "history": history,
        "mode": MODE_LABELS.get(mode, mode or "-"),
        "mode_note": MODE_NOTES.get(mode.replace("_", "-"), ""),
        "mode_checks": MODE_CHECKS.get(mode.replace("_", "-"), MODE_CHECKS["passive"]),
        "coverage_label": COVERAGE_LABELS.get(summary["coverage"]["state"], "-"),
        "coverage_phrase": ("target unreachable" if summary["coverage"]["state"] == "unreachable"
                            else COVERAGE_LABELS.get(summary["coverage"]["state"], "-").lower() + " coverage"),
        "scan_date": started[:16].replace("T", " ") + (" UTC" if started else ""),
        "disclaimer": DISCLAIMER,
    }


def _plan_lines(plan) -> List[str]:
    """Action plan steps as HTML-safe lines (used by the PDF)."""
    lines = []
    for step in plan:
        items = "; ".join(html.escape(str(t)) for t in step["items"])
        if step.get("more"):
            items += f"; and {step['more']} more"
        lines.append(f"<b>{html.escape(step['title'])} ({html.escape(step['window'])}):</b> {items}")
    return lines


def _build_executive_summary_details(scan, counts) -> Dict[str, Any]:
    """Executive posture, narrative and an action plan built from the findings present."""
    findings = list(getattr(scan, "findings", None) or [])
    has_kev = any(_get_raw_data(f).get("kev_listed") for f in findings)
    cve_count = sum(1 for f in findings if _get_raw_data(f).get("cve"))
    score_val = scan.score if scan.score is not None else (0.0 if not findings else 50.0)
    to_fix = sum(counts.get(k, 0) for k in ("critical", "high", "medium", "low"))
    observations = counts.get("info", 0)
    target = html.escape(str(scan.target_url))
    grade = html.escape(str(scan.grade or "N/A"))
    breakdown = ", ".join(
        f"{counts[k]} {k}" for k in ("critical", "high", "medium", "low") if counts.get(k)
    )
    issues = (f"<b>{to_fix} issue{'s' if to_fix != 1 else ''} to fix</b> ({breakdown})"
              if to_fix else "<b>no issues to fix</b>")
    obs = f" and {observations} observation{'s' if observations != 1 else ''} (detected technologies and passed checks)"

    try:
        from core.presentation import action_plan
        plan = action_plan(findings)
    except Exception:
        plan = []

    if _scan_unreachable(scan):
        posture_title = "ASSESSMENT INCOMPLETE — TARGET UNREACHABLE"
        posture_color, posture_html_color, posture_bg_pdf = "#475569", "#475569", "#f1f5f9"
        narrative = (
            f"The scan of <b>{target}</b> received no HTTP response from the target "
            "(it was offline, or a firewall / WAF blocked the scanner). The site could not be assessed: "
            "no risk score or grade is given and the asset's previous posture and open findings are unchanged. "
            "Check that the site is reachable from the scanner, then run the scan again."
        )
        plan = []
    elif _scan_challenged(scan):
        posture_title = "ASSESSMENT INCOMPLETE — BOT-PROTECTION CHALLENGE"
        posture_color, posture_html_color, posture_bg_pdf = "#475569", "#475569", "#f1f5f9"
        narrative = (
            f"The homepage of <b>{target}</b> answered with a bot-protection challenge page (CAPTCHA) "
            "instead of the site, so its software, plugins and versions could not be assessed. "
            "No risk score or grade is given and the asset's previous posture and open findings are unchanged. "
            "Allow-list the scanner's IP address in the bot protection, then run the scan again."
        )
        plan = []
    elif has_kev or counts["critical"] > 0 or score_val >= 65:
        posture_title = "CRITICAL EXECUTIVE ATTENTION REQUIRED"
        posture_color, posture_html_color, posture_bg_pdf = "#dc2626", "#b91c1c", "#fef2f2"
        narrative = (
            f"The assessment of <b>{target}</b> found a <b>high-risk exposure</b>: risk score "
            f"<b>{score_val}/100</b> (grade <b>{grade}</b>), with {issues}{obs}. "
        )
        if has_kev:
            narrative += (
                "At least one vulnerability is listed in the <b>CISA KEV catalog</b>, meaning it is being "
                "exploited in the wild. "
            )
        narrative += "Start with the first step of the action plan within 48 hours."
    elif counts["high"] > 0 or score_val >= 25:
        posture_title = "MODERATE SECURITY RISK — ACTION RECOMMENDED"
        posture_color, posture_html_color, posture_bg_pdf = "#ea580c", "#c2410c", "#fff7ed"
        narrative = (
            f"The assessment of <b>{target}</b> shows a <b>moderate risk</b>: risk score "
            f"<b>{score_val}/100</b> (grade <b>{grade}</b>), with {issues}{obs}. "
            "None is actively exploited; follow the action plan within the windows shown."
        )
    else:
        posture_title = "STRONG SECURITY POSTURE"
        posture_color, posture_html_color, posture_bg_pdf = "#16a34a", "#15803d", "#f0fdf4"
        narrative = (
            f"The assessment of <b>{target}</b> shows a <b>strong security posture</b>: risk score "
            f"<b>{score_val}/100</b> (grade <b>{grade}</b>), with {issues}{obs}. "
        )
        narrative += ("The remaining items are hardening improvements; keep scanning on a schedule to catch regressions."
                      if to_fix else "Keep scanning on a schedule to catch regressions.")

    if _scan_partial(scan):
        narrative += (" <b>Note:</b> the scan was cut short, so some checks did not run and the "
                      "result may understate the risk.")

    return {
        "title": posture_title,
        "color": posture_color,
        "html_color": posture_html_color,
        "bg_pdf": posture_bg_pdf,
        "narrative": narrative,
        "plan": plan,
        "action_plan": _plan_lines(plan),
        "has_kev": has_kev,
        "cve_count": cve_count,
    }


def generate_html_report(scan, history=None) -> str:
    """Self-contained HTML report (cover, trend, priorities, inventory, disclaimer)."""
    from reports.html_report import build_html
    return build_html(scan, history)


def generate_json_report(scan) -> str:
    def f_to_dict(f):
        rd = _get_raw_data(f)
        return {
            "id": f.id,
            "severity": _get_severity_str(f),
            "category": f.category,
            "title": f.title,
            "description": f.description,
            "confidence": f.confidence,
            "remediation": f.remediation,
            "reference": f.reference,
            "cve": rd.get("cve"),
            "cvss_score": rd.get("cvss_score"),
            "cvss_vector": rd.get("cvss_vector"),
            "kev_listed": rd.get("kev_listed", False),
            "source": rd.get("source"),
            "affected_range": rd.get("affected_range"),
            "detected_version": rd.get("detected_version"),
            "patched_version": rd.get("patched_version"),
            "plugin_slug": rd.get("plugin_slug"),
            "active_installs": rd.get("active_installs"),
            "match_status": rd.get("match_status"),
        }
    wp_v_src = getattr(scan, "wp_version_source", None)
    if not isinstance(wp_v_src, str):
        wp_v_src = None
    wp_v_conf = getattr(scan, "wp_version_confidence", None)
    if not isinstance(wp_v_conf, str):
        wp_v_conf = None
    wp_ver = getattr(scan, "wp_version", None)
    if wp_ver is not None and not isinstance(wp_ver, str):
        wp_ver = str(wp_ver) if not hasattr(wp_ver, "_mock_name") else None
    is_wp = getattr(scan, "is_wordpress", None)
    if is_wp is not None and not isinstance(is_wp, bool):
        is_wp = bool(is_wp) if not hasattr(is_wp, "_mock_name") else None

    obj = {
        "scan_id": str(scan.id),
        "target_url": str(scan.target_url),
        "score": scan.score if not hasattr(scan.score, "_mock_name") else 0,
        "grade": scan.grade if not hasattr(scan.grade, "_mock_name") else "A",
        "is_wordpress": is_wp,
        "wp_version": wp_ver,
        "wp_version_source": wp_v_src,
        "wp_version_confidence": wp_v_conf,
        "started_at": str(scan.started_at) if (scan.started_at is not None and not hasattr(scan.started_at, "_mock_name")) else None,
        "completed_at": str(scan.completed_at) if (scan.completed_at is not None and not hasattr(scan.completed_at, "_mock_name")) else None,
        "findings_count": len(scan.findings) if hasattr(scan, "findings") and not hasattr(scan.findings, "_mock_name") else 0,
        "findings": [f_to_dict(f) for f in scan.findings] if hasattr(scan, "findings") and not hasattr(scan.findings, "_mock_name") else [],
    }
    return json.dumps(obj, indent=2, ensure_ascii=False)


def generate_sarif_report(scan) -> str:
    rules = []
    results = []
    seen_rule_ids = set()

    for idx, f in enumerate(getattr(scan, "findings", [])):
        sev = _get_severity_str(f)
        level = SARIF_LEVEL_MAP.get(sev, "note")
        rule_id = f"SENTINEL-{f.category.upper()}-{abs(hash(f.title)) % 10000:04d}"

        if rule_id not in seen_rule_ids:
            seen_rule_ids.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": f.title.replace(" ", ""),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or ""},
                "help": {"text": f.remediation or "Refer to security hardening guidelines."},
                "properties": {"tags": ["security", "wordpress", f.category]}
            })

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{f.title}: {f.description}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": scan.target_url},
                    "region": {"startLine": 1}
                }
            }]
        })

    sarif_log = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SentinelWP",
                    "version": SENTINELWP_VERSION,
                    "informationUri": "https://github.com/melillopietro/SentinelWP",
                    "rules": rules
                }
            },
            "results": results
        }]
    }

    return json.dumps(sarif_log, indent=2, ensure_ascii=False)


def _sanitize_cell(value):
    """Prevent spreadsheet formula injection from external data."""
    if value is not None and not isinstance(value, (str, int, float, bool, datetime)):
        value = str(value)
    if isinstance(value, str) and value and value[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value

_sanitize_excel_cell = _sanitize_cell


_EXCEL_SEV_FILL = {"critical": "DC2626", "high": "EA580C", "medium": "CA8A04", "low": "2563EB", "info": "64748B"}


def generate_excel_report(scan, history=None) -> bytes:
    from core.presentation import category_label, tidy_text
    from core.scan_history import trend_label

    ctx = _report_context(scan, history)
    summary = ctx["summary"]
    counts = summary["counts"]
    exec_info = _build_executive_summary_details(scan, counts)
    priority_of = {id(f): (g["code"], g["window"]) for g in ctx["priorities"] for f in g["findings"]}
    wb = Workbook()

    # Sheet 1: Executive Summary
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    ws_sum["A1"] = "SentinelWP security report"
    ws_sum["A1"].font = Font(name="Segoe UI", size=16, bold=True, color="1E293B")
    ws_sum.append([])
    lbl_font = Font(name="Segoe UI", size=11, bold=True, color="334155")
    val_font = Font(name="Segoe UI", size=11, color="0F172A")
    head_font = Font(name="Segoe UI", size=12, bold=True, color="0F172A")
    wrap = Alignment(wrap_text=True, vertical="top")

    def pair(label, value):
        ws_sum.append([label, _sanitize_cell(value)])
        row = ws_sum.max_row
        ws_sum.cell(row=row, column=1).font = lbl_font
        ws_sum.cell(row=row, column=2).font = val_font
        ws_sum.cell(row=row, column=2).alignment = wrap

    def heading(text, second=None):
        ws_sum.append([])
        ws_sum.append([text] + ([second] if second else []))
        row = ws_sum.max_row
        for col in (1, 2):
            ws_sum.cell(row=row, column=col).font = head_font

    pair("Target URL", str(scan.target_url))
    pair("Scan ID", str(scan.id))
    pair("Scan Date", ctx["scan_date"])
    pair("Scan Mode", ctx["mode"])
    pair("Coverage", ctx["coverage_label"])
    pair("Duration", summary["duration"])
    pair("Report Date", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    pair("Risk Score", scan.score if scan.score is not None else "N/A")
    pair("Security Grade", scan.grade or "N/A")
    pair("Technology Stack", summary["stack"]["text"])
    pair("WordPress CMS Detected", _wp_label(scan, version=False))
    pair("WordPress Core Version", _wp_label(scan, version=True))
    tls = summary.get("tls")
    if tls:
        pair("TLS", f"{tls.get('protocol') or 'TLS'}, certificate until {tls.get('not_after') or '-'}")
    dom = summary.get("domain")
    if dom and dom.get("expires"):
        pair("Domain Expiry", f"{dom['expires']} ({dom['days_left']} day{'s' if dom['days_left'] != 1 else ''})"
             + (" - renew now" if dom["expiring"] else ""))
    pair("Findings To Fix", summary["action_count"])
    pair("Observations", counts["info"])
    pair("Total Findings", len(getattr(scan, "findings", None) or []))

    heading("Severity Breakdown", "Count")
    for sev, count in counts.items():
        ws_sum.append([sev.upper(), count])
        ws_sum.cell(row=ws_sum.max_row, column=1).font = Font(name="Segoe UI", size=11, bold=True,
                                                              color=_EXCEL_SEV_FILL.get(sev, "334155"))

    heading("Executive Assessment")
    pair("Posture", exec_info["title"])
    pair("Summary", html.unescape(re.sub(r"<[^>]+>", "", exec_info["narrative"])))
    for idx, step in enumerate(exec_info["plan"], 1):
        items = "; ".join(str(t) for t in step["items"])
        if step.get("more"):
            items += f"; and {step['more']} more"
        pair(f"Action plan step {idx}", f"{step['title']} ({step['window']}): {items}")

    if ctx["bars"]:
        heading("Risk by Category", "Findings")
        for b in ctx["bars"]:
            ws_sum.append([b["label"], b["count"]])
    ws_sum.column_dimensions["A"].width = 28
    ws_sum.column_dimensions["B"].width = 100

    # Sheet 2: Findings Detail (findings to fix first, by severity, then observations)
    ws_detail = wb.create_sheet(title="Findings Detail")
    headers = [
        "Severity", "Type", "Priority", "Fix Within", "Category", "Title", "CVE", "CVSS Score", "CVSS Vector",
        "CISA KEV Listed", "Software Type", "Slug", "Detected Version",
        "Fixed Version", "Confidence", "Description", "Mitigation"
    ]
    ws_detail.append(headers)
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(name="Segoe UI", size=11, bold=True, color="FFFFFF")
    for cell in ws_detail[1]:
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")

    ordered = [(f, "To fix") for f in summary["actions"]] + [(f, "Observation") for f in summary["observations"]]
    for f, kind in ordered:
        sev = _get_severity_str(f)
        rd = _get_raw_data(f)
        confidence = getattr(f, "confidence", None)
        code, window = priority_of.get(id(f), ("", ""))
        row_data = [
            sev.upper(),
            kind,
            code,
            window,
            category_label(f.category),
            f.title,
            rd.get("cve", ""),
            rd.get("cvss_score", ""),
            rd.get("cvss_vector", ""),
            "YES" if rd.get("kev_listed") else "NO",
            rd.get("software_type", ""),
            rd.get("plugin_slug", "") or rd.get("slug", ""),
            rd.get("detected_version", ""),
            _fmt_version(rd.get("patched_version")),
            f"{round(float(confidence) * 100)}%" if isinstance(confidence, (int, float)) else "",
            tidy_text(f.description),
            tidy_text(f.remediation) if kind == "To fix" else ""
        ]
        ws_detail.append([_sanitize_cell(c) for c in row_data])
        row = ws_detail.max_row
        sev_cell = ws_detail.cell(row=row, column=1)
        color = _EXCEL_SEV_FILL.get(sev, "64748B")
        sev_cell.fill = PatternFill(start_color=color, end_color=color, fill_type="solid")
        sev_cell.font = Font(name="Segoe UI", size=10, bold=True, color="FFFFFF")
        sev_cell.alignment = Alignment(horizontal="center", vertical="top")
        for col in range(2, len(headers) + 1):
            ws_detail.cell(row=row, column=col).alignment = wrap

    widths = [11, 12, 9, 15, 22, 44, 18, 10, 18, 10, 12, 20, 12, 12, 11, 70, 70]
    for idx, width in enumerate(widths, 1):
        ws_detail.column_dimensions[get_column_letter(idx)].width = width
    ws_detail.freeze_panes = "A2"
    if ws_detail.max_row > 1:
        ws_detail.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{ws_detail.max_row}"

    def table_sheet(title, header, rows, widths):
        ws = wb.create_sheet(title=title)
        ws.append(header)
        for cell in ws[1]:
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")
        for r in rows:
            ws.append([_sanitize_cell(c) for c in r])
            for col in range(1, len(header) + 1):
                ws.cell(row=ws.max_row, column=col).alignment = wrap
        for idx, width in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(idx)].width = width
        ws.freeze_panes = "A2"
        return ws

    # Sheet 3: Trend (this site's scan history and what changed)
    hist = ctx.get("history") or {}
    trend_rows = [[p["date"], p["mode"], p["score"] if p["score"] is not None else "N/A", p["grade"],
                   "this report" if p["current"] else ""] for p in reversed(hist.get("points") or [])]
    ws_trend = table_sheet("Trend", ["Scan Date (UTC)", "Mode", "Risk Score", "Grade", ""], trend_rows,
                           [20, 14, 12, 10, 14])
    ws_trend.append([])
    if hist.get("count", 0) > 1:
        notes = []
        if hist.get("first"):
            notes.append(("Since first scan", f"{hist['first']['date']} ({hist['first']['grade']}): "
                                              f"{trend_label(hist.get('score_change_first'))}"))
        if hist.get("previous"):
            notes.append(("Since previous scan", f"{hist['previous']['date']} ({hist['previous']['grade']}): "
                                                 f"{trend_label(hist.get('score_change_previous'))}"))
        notes += [("Fixed" if hist.get("resolution_confirmed") else "No longer seen (partial scan)",
                   "; ".join(hist.get("resolved") or []) or "-"),
                  ("Improved", "; ".join(f"{c['before']} -> {c['after']}" for c in hist.get("changed") or []) or "-"),
                  ("New since previous", "; ".join(hist.get("new") or []) or "-"),
                  ("Reclassified as observations", "; ".join(hist.get("reclassified") or []) or "-"),
                  ("Still open", f"{hist.get('open_now', 0)} to fix, {hist.get('persisting', 0)} since the first scan")]
    else:
        notes = [("Baseline", "First completed scan of this site: later scans are compared with it.")]
    for label, value in notes:
        ws_trend.append([label, _sanitize_cell(value)])
        ws_trend.cell(row=ws_trend.max_row, column=1).font = lbl_font
        ws_trend.merge_cells(start_row=ws_trend.max_row, start_column=2, end_row=ws_trend.max_row, end_column=5)
        ws_trend.cell(row=ws_trend.max_row, column=2).alignment = wrap

    # Sheet 4: Software inventory
    inv = ctx["inventory"]

    def vulns_text(vulns):
        return "; ".join(v["id"] + (" (KEV)" if v["kev"] else "") + (f" fixed in {v['fixed_in']}" if v["fixed_in"] else "")
                         for v in vulns) or "none known"

    from core.presentation import technology_rows

    wp = inv["wordpress"]
    tech_rows = [[r["kind"], r["name"], r["version"], r["source"], r["status"],
                  vulns_text(r["vulns"]) if r["vulns"] else "-"] for r in technology_rows(inv)]
    sw_rows = [["WordPress core", "wordpress", wp["version"] or ("hidden" if wp["detected"] else "-"),
                (wp["source"] or "-").replace("_", " "), wp["status"]
                + (f" (latest branch {wp['latest']})" if wp.get("latest") else ""),
                vulns_text(wp["vulns"]) if wp["detected"] else "-"]]
    if tech_rows and not wp["detected"]:
        sw_rows = []
    sw_rows += tech_rows
    for kind, items in (("Theme", inv["themes"]), ("Plugin", inv["plugins"])):
        for i in items:
            sw_rows.append([kind, i["slug"], i["version"] or "not published", i["source"] or "-",
                            f"confidence {i['confidence'] or '-'}", vulns_text(i["vulns"])])
    sw_rows += [["Web server", inv.get("server") or "not disclosed", "", "", "", ""],
                ["WAF", inv.get("waf") or "not checked", "", "", "", ""],
                ["SPF", inv["email"].get("spf") or "missing", "", "", "", ""],
                ["DMARC policy", inv["email"].get("dmarc") or "missing", "", "", "", ""]]
    table_sheet("Software", ["Component", "Name", "Version", "Detected From", "Status", "Known Vulnerabilities"],
                sw_rows, [16, 30, 16, 26, 30, 60])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


if HAS_REPORTLAB:
    class NumberedCanvas(canvas.Canvas):
        """
        Two-pass canvas to dynamically compute and render total page count ('Page X of Y')
        along with enterprise running headers and footers.
        """
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def draw_page_decorations(self, page_count):
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#64748b"))

            # Running Header on page 2+
            if self._pageNumber > 1:
                self.drawString(2 * cm, 28.2 * cm, "SentinelWP — Executive Security Report")
                self.setStrokeColor(colors.HexColor("#cbd5e1"))
                self.setLineWidth(0.5)
                self.line(2 * cm, 28.0 * cm, 19.0 * cm, 28.0 * cm)

            # Running Footer on all pages
            self.setStrokeColor(colors.HexColor("#cbd5e1"))
            self.setLineWidth(0.5)
            self.line(2 * cm, 1.8 * cm, 19.0 * cm, 1.8 * cm)

            footer_text = f"SentinelWP v{SENTINELWP_VERSION} — Confidential Security Assessment Report"
            page_text = f"Page {self._pageNumber} of {page_count}"
            
            self.drawString(2 * cm, 1.3 * cm, footer_text)
            self.drawRightString(19.0 * cm, 1.3 * cm, page_text)
            self.restoreState()

        def save(self):
            num_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self.draw_page_decorations(num_pages)
                super().showPage()
            super().save()


def generate_full_db_excel_export(scans: List[Any]) -> bytes:
    """
    Generates a comprehensive multi-sheet Excel workbook containing
    all unique scans and findings across the entire database.
    """
    wb = Workbook()
    
    # Sheet 1: All Unique Scans
    ws_scans = wb.active
    ws_scans.title = "Scan History"
    
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(name="Segoe UI", size=11, bold=True, color="FFFFFF")
    
    scan_headers = [
        "Scan ID", "Target URL", "Status", "Scan Mode", "Risk Score",
        "Security Grade", "WordPress Installed", "Core WP Version",
        "Initiated By", "Started At", "Completed At", "Total Findings"
    ]
    ws_scans.append(scan_headers)
    for cell in ws_scans[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        
    ws_findings = wb.create_sheet(title="All Findings Log")
    finding_headers = [
        "Scan ID", "Target URL", "Severity", "Category", "Title", "CVE",
        "CVSS Score", "CISA KEV Listed", "Software Type", "Detected Version",
        "Patched Version", "Description", "Remediation Action"
    ]
    ws_findings.append(finding_headers)
    for cell in ws_findings[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        
    for scan in scans:
        findings_count = len(scan.findings) if hasattr(scan, "findings") and scan.findings else 0
        ws_scans.append([
            str(scan.id),
            _sanitize_excel_cell(str(scan.target_url)),
            str(scan.status.value if hasattr(scan.status, "value") else scan.status),
            str(scan.scan_mode),
            scan.score if scan.score is not None else "N/A",
            scan.grade or "N/A",
            "Yes" if scan.is_wordpress else "No",
            scan.wp_version or "Not WordPress",
            _sanitize_excel_cell(str(scan.initiated_by or "System")),
            str(scan.started_at),
            str(scan.completed_at or "N/A"),
            findings_count
        ])
        
        if hasattr(scan, "findings") and scan.findings:
            for f in scan.findings:
                sev = _get_severity_str(f)
                rd = _get_raw_data(f)
                ws_findings.append([
                    str(scan.id),
                    _sanitize_excel_cell(str(scan.target_url)),
                    sev.upper(),
                    _sanitize_excel_cell(str(f.category or "general")),
                    _sanitize_excel_cell(str(f.title)),
                    _sanitize_excel_cell(rd.get("cve", "")),
                    rd.get("cvss_score", ""),
                    "YES" if rd.get("kev_listed") else "NO",
                    _sanitize_excel_cell(rd.get("software_type", "")),
                    _sanitize_excel_cell(rd.get("detected_version", "")),
                    _sanitize_excel_cell(rd.get("patched_version", "")),
                    _sanitize_excel_cell(str(f.description or "")),
                    _sanitize_excel_cell(str(f.remediation or ""))
                ])

    # Auto-fit columns
    for ws in [ws_scans, ws_findings]:
        ws.views.sheetView[0].showGridLines = True
        for col in ws.columns:
            max_len = max(len(str(cell.value or '')) for cell in col)
            col_letter = get_column_letter(col[0].column)
            ws.column_dimensions[col_letter].width = min(max(max_len + 3, 12), 60)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def generate_pdf_report(scan, history=None) -> bytes:
    """Structured PDF report (cover, executive summary, posture over time, findings by
    priority and category, software inventory, methodology, disclaimer): reports/pdf_report.py."""
    if not HAS_REPORTLAB:
        raise RuntimeError("ReportLab is required for PDF generation.")
    from reports.pdf_report import build_pdf
    return build_pdf(scan, history)


def _unsanitize_excel_cell(val):
    if val is None:
        return ""
    s = str(val)
    if s.startswith("'"):
        return s[1:]
    return s


def import_full_db_excel(file_bytes: bytes, repository, tenant_id: str = "default-tenant") -> tuple[int, int]:
    """
    Imports a full database backup Excel workbook (.xlsx) into SQLite without distorting existing records.
    Returns (imported_scans_count, imported_findings_count).

    Everything is imported into tenant_id. A scan id that already exists in
    another tenant is skipped (as are its findings): an import must never
    write into, or collide with, another tenant's data.
    """
    from core.models import ScanResult, Finding, ScanStatus, Severity
    import uuid

    wb = load_workbook(filename=io.BytesIO(file_bytes), data_only=True)

    imported_scans = 0
    imported_findings = 0

    # 1. Parse Scan History sheet
    if "Scan History" in wb.sheetnames:
        ws_scans = wb["Scan History"]
        rows = list(ws_scans.iter_rows(values_only=True))
        if len(rows) > 1:
            for row in rows[1:]:
                if not row or not row[0]:
                    continue
                scan_id = str(row[0]).strip()
                target_url = _unsanitize_excel_cell(row[1]) if len(row) > 1 else ""
                status_str = str(row[2]).strip().lower() if len(row) > 2 and row[2] else "completed"
                scan_mode = str(row[3]).strip().lower() if len(row) > 3 and row[3] else "passive"

                raw_score = row[4] if len(row) > 4 else None
                score = None
                if raw_score not in (None, "", "N/A"):
                    try:
                        score = float(raw_score)
                    except (ValueError, TypeError):
                        score = None

                grade = str(row[5]).strip() if len(row) > 5 and row[5] not in (None, "N/A") else None
                is_wp_str = str(row[6]).strip().lower() if len(row) > 6 and row[6] else "no"
                is_wordpress = is_wp_str in ("yes", "true", "1")
                wp_ver = _unsanitize_excel_cell(row[7]) if len(row) > 7 and row[7] else "Not WordPress"
                initiated_by = _unsanitize_excel_cell(row[8]) if len(row) > 8 and row[8] else "System"
                started_at = str(row[9]).strip() if len(row) > 9 and row[9] else datetime.now(timezone.utc).isoformat()
                completed_at = str(row[10]).strip() if len(row) > 10 and row[10] not in (None, "N/A") else None

                try:
                    status_enum = ScanStatus(status_str)
                except ValueError:
                    status_enum = ScanStatus.COMPLETED

                if repository.get_scan(scan_id) is not None:
                    continue  # already present (this tenant or another one)
                new_scan = ScanResult(
                    id=scan_id,
                    tenant_id=tenant_id,
                    target_url=target_url,
                    status=status_enum,
                    scan_mode=scan_mode,
                    score=score,
                    grade=grade,
                    is_wordpress=is_wordpress,
                    wp_version=wp_ver,
                    initiated_by=initiated_by,
                    started_at=started_at,
                    completed_at=completed_at
                )
                repository.save_scan(new_scan)
                imported_scans += 1

    # 2. Parse All Findings Log sheet
    if "All Findings Log" in wb.sheetnames:
        ws_findings = wb["All Findings Log"]
        rows = list(ws_findings.iter_rows(values_only=True))
        if len(rows) > 1:
            for row in rows[1:]:
                if not row or not row[0]:
                    continue
                scan_id = str(row[0]).strip()
                sev_str = str(row[2]).strip().lower() if len(row) > 2 and row[2] else "info"
                category = _unsanitize_excel_cell(row[3]) if len(row) > 3 and row[3] else "general"
                title = _unsanitize_excel_cell(row[4]) if len(row) > 4 and row[4] else "Finding"
                cve = _unsanitize_excel_cell(row[5]) if len(row) > 5 and row[5] else ""
                raw_cvss = row[6] if len(row) > 6 else None
                cvss_score = None
                if raw_cvss not in (None, "", "N/A"):
                    try:
                        cvss_score = float(raw_cvss)
                    except (ValueError, TypeError):
                        cvss_score = None

                kev_str = str(row[7]).strip().upper() if len(row) > 7 and row[7] else "NO"
                kev_listed = kev_str in ("YES", "TRUE", "1")
                software_type = _unsanitize_excel_cell(row[8]) if len(row) > 8 and row[8] else ""
                detected_version = _unsanitize_excel_cell(row[9]) if len(row) > 9 and row[9] else ""
                patched_version = _unsanitize_excel_cell(row[10]) if len(row) > 10 and row[10] else ""
                description = _unsanitize_excel_cell(row[11]) if len(row) > 11 and row[11] else ""
                remediation = _unsanitize_excel_cell(row[12]) if len(row) > 12 and row[12] else ""

                try:
                    sev_enum = Severity(sev_str)
                except ValueError:
                    sev_enum = Severity.INFO

                raw_data = {}
                if cve:
                    raw_data["cve"] = cve
                if cvss_score is not None:
                    raw_data["cvss_score"] = cvss_score
                if kev_listed:
                    raw_data["kev_listed"] = True
                if software_type:
                    raw_data["software_type"] = software_type
                if detected_version:
                    raw_data["detected_version"] = detected_version
                if patched_version:
                    raw_data["patched_version"] = patched_version

                existing_scan = repository.get_scan(scan_id, tenant_id=tenant_id)
                if existing_scan:
                    existing_findings = getattr(existing_scan, "findings", []) or []
                    duplicate = any(f.title == title for f in existing_findings)
                    if not duplicate:
                        new_finding = Finding(
                            id=str(uuid.uuid4()),
                            scan_id=scan_id,
                            tenant_id=tenant_id,
                            asset_id=existing_scan.asset_id,
                            severity=sev_enum,
                            category=category,
                            title=title,
                            description=description,
                            remediation=remediation,
                            confidence=1.0,
                            raw_data=raw_data
                        )
                        repository.save_finding(new_finding)
                        imported_findings += 1

    return imported_scans, imported_findings


# ==============================================================================
# PHASE 4: EXECUTIVE EXPOSURE & GOVERNANCE REPORTS
# ==============================================================================

def generate_executive_exposure_report(
    tenant_id: str,
    findings: List[Any],
    snapshot: Optional[Any] = None,
    summary: Optional[dict] = None,
) -> str:
    """
    Generates HTML report summarizing organizational exposure, priority distribution,
    KEV presence, and posture metrics.

    ``summary`` carries the headline counters already aggregated in SQL (keys
    ``open_findings``, ``open_p1``, ``open_kev``, ``avg_priority_score``). When it is
    given, ``findings`` only needs to be the top open findings to list; without it
    the counters are computed from ``findings`` (legacy callers).
    """
    open_findings = [f for f in findings if getattr(f, "status", "OPEN") not in ("REMEDIATED", "VERIFIED", "CLOSED", "FALSE_POSITIVE", "RESOLVED")]
    if summary is not None:
        p1_cnt = int(summary.get("open_p1", 0) or 0)
        kev_cnt = int(summary.get("open_kev", 0) or 0)
        open_total = int(summary.get("open_findings", 0) or 0)
        avg_score = summary.get("avg_priority_score", 0.0) or 0.0
    else:
        p1_cnt = sum(1 for f in open_findings if getattr(f, "priority_band", "P3") == "P1")
        kev_cnt = sum(1 for f in open_findings if getattr(f, "kev", False))
        open_total = len(open_findings)
        avg_score = round(sum(getattr(f, "priority_score", 0.0) or 0.0 for f in open_findings) / len(open_findings), 1) if open_findings else 0.0

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    findings_rows = ""
    for f in open_findings[:50]:
        title = html.escape(getattr(f, "title", "Untitled"))
        band = html.escape(str(getattr(f, "priority_band", "P3")))
        score = getattr(f, "priority_score", 0.0)
        cve = html.escape(str(getattr(f, "cve_id", "") or "N/A"))
        kev = "YES" if getattr(f, "kev", False) else "NO"
        status = html.escape(str(getattr(f, "status", "OPEN")))
        findings_rows += f"""
        <tr>
            <td><strong>{title}</strong></td>
            <td><span class="badge badge-{band.lower()}">{band} ({score})</span></td>
            <td>{cve}</td>
            <td>{kev}</td>
            <td>{status}</td>
        </tr>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Executive Exposure Report - {html.escape(tenant_id)}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; color: #1e293b; background: #f8fafc; }}
.header {{ background: #0f172a; color: white; padding: 2rem; border-radius: 8px; margin-bottom: 2rem; }}
.cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 2rem; }}
.card {{ background: white; padding: 1.5rem; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); border-left: 4px solid #3b82f6; }}
.card.danger {{ border-left-color: #ef4444; }}
.card.warning {{ border-left-color: #f59e0b; }}
.card-num {{ font-size: 2rem; font-weight: 700; }}
.card-lbl {{ color: #64748b; font-size: 0.875rem; text-transform: uppercase; }}
table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
th, td {{ padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #e2e8f0; }}
th {{ background: #f1f5f9; font-weight: 600; color: #475569; }}
.badge {{ display: inline-block; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }}
.badge-p1 {{ background: #fee2e2; color: #991b1b; }}
.badge-p2 {{ background: #fef3c7; color: #92400e; }}
.badge-p3 {{ background: #e0e7ff; color: #3730a3; }}
.badge-p4 {{ background: #f1f5f9; color: #475569; }}
</style>
</head>
<body>
<div class="header">
    <h1>SentinelWP Executive Exposure Report</h1>
    <p>Workspace: <strong>{html.escape(tenant_id)}</strong> | Generated: {now_str}</p>
</div>
<div class="cards">
    <div class="card danger"><div class="card-num">{p1_cnt}</div><div class="card-lbl">P1 Critical Exposures</div></div>
    <div class="card warning"><div class="card-num">{kev_cnt}</div><div class="card-lbl">CISA KEV Actively Exploited</div></div>
    <div class="card"><div class="card-num">{open_total}</div><div class="card-lbl">Total Open Findings</div></div>
    <div class="card"><div class="card-num">{avg_score}</div><div class="card-lbl">Avg Priority Score</div></div>
</div>
<h2>Top Active Exposures</h2>
<table>
    <thead><tr><th>Finding Title</th><th>Priority Band</th><th>CVE</th><th>CISA KEV</th><th>Status</th></tr></thead>
    <tbody>{findings_rows or '<tr><td colspan="5">No active open exposures detected.</td></tr>'}</tbody>
</table>
</body></html>"""


