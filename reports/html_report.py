"""HTML security report: the same structure as the PDF (reports/pdf_report.py),
self-contained (inline CSS and SVG, a few lines of JS for filtering), light
and print-friendly (the cover prints on its own page)."""
from __future__ import annotations

import html
from datetime import datetime, timezone

from core import brand
from core.version import __version__ as SENTINELWP_VERSION
from core.presentation import INVENTORY_SECTION, report_title, technology_rows, verified_facts

SEV_HEX = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#64748b"}
GRADE_HEX = {"A": "#16a34a", "B": "#0e7490", "C": "#d97706", "D": "#ea580c", "E": "#dc2626", "F": "#dc2626"}
PRIORITY_HEX = {"urgent": SEV_HEX["critical"], "high": SEV_HEX["high"], "software": SEV_HEX["medium"],
                "hardening": SEV_HEX["low"]}
PRIORITY_NOTES = {
    "urgent": "Critical issues or vulnerabilities actively exploited in the wild (CISA KEV).",
    "high": "High-severity weaknesses that an attacker can use directly.",
    "software": "Outdated or vulnerable software: WordPress core, themes and plugins, or the site's platform.",
    "hardening": "Defence-in-depth: security headers, email authentication, information disclosure.",
}


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _grade_hex(grade, graded=True) -> str:
    return GRADE_HEX.get(str(grade or "")[:1], "#94a3b8") if graded else "#94a3b8"


CSS = """
:root { --navy:#0f172a; --ink:#1e293b; --soft:#475569; --muted:#64748b; --line:#e2e8f0; --panel:#f8fafc;
  --bg:#f1f5f9; --accent:#4f46e5; --cyan:#22d3ee; --indigo:#818cf8; }
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
  background:var(--bg); color:var(--ink); line-height:1.55; font-size:14px; }
a { color:var(--accent); }
.page { max-width:1040px; margin:0 auto; padding:0 24px 48px; }
/* cover */
.cover { background: radial-gradient(1200px 500px at 85% 10%, #312e81 0%, transparent 60%),
  linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%); color:#fff; position:relative; overflow:hidden; }
.cover::after { content:""; position:absolute; left:0; right:0; bottom:0; height:4px;
  background:linear-gradient(90deg, var(--indigo), var(--cyan)); }
.cover-inner { max-width:1040px; margin:0 auto; padding:36px 24px 56px; position:relative; }
.brand { display:flex; align-items:center; gap:14px; }
.brand svg { filter: drop-shadow(0 8px 20px rgba(99,102,241,.45)); }
.brand b { font-size:22px; letter-spacing:-.02em; }
.brand b span { background:linear-gradient(120deg, var(--indigo), var(--cyan)); -webkit-background-clip:text;
  background-clip:text; color:transparent; }
.brand small { display:block; color:#94a3b8; font-size:12px; }
.conf { position:absolute; right:24px; top:44px; font-size:11px; font-weight:700; letter-spacing:.12em; color:#fbbf24; }
.cover-grid { display:grid; grid-template-columns: 1fr auto; gap:32px; align-items:center; margin-top:64px; }
.kicker { color:#a5b4fc; font-size:12px; font-weight:700; letter-spacing:.14em; }
.cover h1 { font-size:46px; line-height:1.08; letter-spacing:-.03em; margin:10px 0 14px; }
.target { color:var(--cyan); font-size:22px; word-break:break-all; }
.cover-meta { color:#cbd5e1; font-size:13px; margin-top:10px; }
.disc { width:170px; height:170px; border-radius:50%; background:#fff; display:flex; flex-direction:column;
  align-items:center; justify-content:center; border:8px solid var(--g); box-shadow:0 0 0 6px #fff, 0 20px 50px rgba(0,0,0,.35); }
.disc b { font-size:58px; line-height:1; color:var(--g); letter-spacing:-.03em; }
.disc small { font-size:10px; letter-spacing:.12em; color:var(--muted); margin-top:6px; }
.figures { display:grid; grid-template-columns:repeat(4, 1fr); gap:14px; margin:-30px auto 0; max-width:992px;
  position:relative; z-index:2; }
.figure { background:#fff; border:1px solid var(--line); border-radius:14px; padding:16px 18px; box-shadow:0 10px 30px rgba(15,23,42,.08); }
.figure .l { font-size:10.5px; font-weight:700; letter-spacing:.08em; color:var(--muted); }
.figure .v { font-size:28px; font-weight:800; color:var(--navy); letter-spacing:-.02em; margin:4px 0 2px; }
.figure .n { font-size:12px; color:var(--soft); }
.good { color:#16a34a !important; } .bad { color:#dc2626 !important; }
/* layout */
nav.toc { background:#fff; border:1px solid var(--line); border-radius:14px; padding:16px 20px; margin:26px 0 8px;
  display:flex; flex-wrap:wrap; gap:6px 18px; font-size:13px; }
nav.toc a { color:var(--soft); text-decoration:none; } nav.toc a b { color:var(--accent); margin-right:4px; }
section.s { margin-top:34px; }
h2.t { font-size:22px; letter-spacing:-.02em; color:var(--navy); display:flex; gap:10px; align-items:baseline; }
h2.t b { color:var(--accent); }
.intro { color:var(--muted); margin:4px 0 14px; font-size:13.5px; }
h3.sub { font-size:15px; margin:20px 0 8px; color:var(--navy); }
.card { background:#fff; border:1px solid var(--line); border-radius:14px; padding:18px 20px; }
.posture { border-left:5px solid var(--p); }
.posture h4 { color:var(--p); font-size:13px; letter-spacing:.06em; margin-bottom:6px; }
.sevstrip { display:grid; grid-template-columns:repeat(5,1fr); gap:8px; margin:14px 0; }
.sevstrip div { background:#fff; border:1px solid var(--line); border-top:4px solid var(--c); border-radius:10px; padding:10px; text-align:center; }
.sevstrip b { display:block; font-size:24px; color:var(--navy); }
.sevstrip span { font-size:11px; font-weight:700; letter-spacing:.06em; color:var(--c); }
table { width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:12px; overflow:hidden; font-size:13px; }
th { text-align:left; font-size:10.5px; letter-spacing:.07em; text-transform:uppercase; color:#fff; background:var(--navy); padding:9px 12px; }
td { padding:9px 12px; border-top:1px solid var(--line); vertical-align:top; }
tr:nth-child(even) td { background:var(--panel); }
td.k { font-weight:600; width:26%; }
.chip { display:inline-block; font-size:10.5px; font-weight:800; letter-spacing:.05em; color:#fff; background:var(--c);
  padding:2px 8px; border-radius:5px; }
.ok { color:#16a34a; font-weight:600; } .warn { color:#d97706; font-weight:700; }
.plan { display:grid; grid-template-columns:repeat(auto-fit, minmax(220px,1fr)); gap:12px; list-style:none; }
.step { background:#fff; border:1px solid var(--line); border-top:4px solid var(--c); border-radius:12px; padding:14px 16px; }
.step h4 { display:flex; justify-content:space-between; gap:8px; font-size:14px; }
.step h4 span { font-size:11px; color:var(--c); text-transform:uppercase; letter-spacing:.05em; }
.step ul { list-style:none; margin-top:8px; font-size:12.5px; display:grid; gap:3px; }
.step li:before { content:"• "; color:var(--c); font-weight:700; }
.chart { background:#fff; border:1px solid var(--line); border-radius:14px; padding:12px 12px 6px; }
.progress { display:grid; grid-template-columns:repeat(auto-fit, minmax(230px,1fr)); gap:12px; margin-top:12px; }
.progress .card h4 { font-size:13px; color:var(--c); margin-bottom:6px; }
.progress ul { list-style:none; font-size:12.5px; display:grid; gap:3px; }
.prio-head { display:flex; align-items:center; gap:12px; margin:22px 0 10px; }
.prio-head .code { background:var(--c); color:#fff; font-weight:800; border-radius:10px; width:44px; height:44px;
  display:flex; align-items:center; justify-content:center; font-size:15px; }
.prio-head h3 { font-size:16px; } .prio-head p { color:var(--muted); font-size:12.5px; }
.prio-head small { color:var(--soft); font-weight:500; margin-left:6px; }
.finding { background:#fff; border:1px solid var(--line); border-left:5px solid var(--c); border-radius:12px;
  margin-bottom:12px; overflow:hidden; break-inside:avoid; }
.f-top { background:var(--panel); padding:12px 18px; border-bottom:1px solid var(--line); }
.f-top h4 { font-size:15px; } .f-top h4 em { font-style:normal; color:var(--c); margin-right:8px; }
.f-meta { display:flex; flex-wrap:wrap; gap:6px 14px; font-size:12px; color:var(--soft); margin-top:4px; }
.f-meta b { color:var(--ink); }
.tag { font-size:11px; font-weight:700; padding:1px 7px; border-radius:4px; border:1px solid; }
.tag-kev { color:#b91c1c; border-color:#fecaca; background:#fef2f2; }
.tag-cve { color:#1d4ed8; border-color:#bfdbfe; background:#eff6ff; }
.f-body { padding:12px 18px; font-size:13.5px; display:grid; gap:8px; }
.f-body .lbl { font-weight:700; }
.mitigation { background:#eef2ff; border:1px solid #c7d2fe; border-radius:10px; padding:10px 14px; }
.mitigation .lbl { color:#4338ca; }
.refs { font-size:12px; color:var(--muted); word-break:break-all; }
.controls { display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap; margin:8px 0 4px; }
.tabs { display:flex; gap:6px; flex-wrap:wrap; }
.tab { border:1px solid var(--line); background:#fff; color:var(--soft); padding:5px 12px; border-radius:999px;
  font-size:12.5px; font-weight:600; cursor:pointer; }
.tab.active { background:var(--navy); color:#fff; border-color:var(--navy); }
.search { border:1px solid var(--line); border-radius:8px; padding:6px 12px; font-size:13px; width:260px; max-width:100%; }
.bar { height:8px; background:#eef2f7; border-radius:999px; overflow:hidden; min-width:120px; }
.bar i { display:block; height:100%; border-radius:999px; }
.banner { border:1px solid #fde68a; background:#fffbeb; color:#78350f; border-radius:12px; padding:12px 16px; margin-top:22px; font-size:13px; }
.banner.unreachable { border-color:#cbd5e1; background:#f8fafc; color:#334155; }
.empty { padding:14px 18px; border:1px solid #bbf7d0; background:#f0fdf4; border-radius:12px; }
.grades { display:grid; grid-template-columns:repeat(9,1fr); gap:4px; margin-top:8px; }
.grades div { border-radius:8px; text-align:center; padding:6px 0; background:var(--c); color:#fff; font-weight:800; font-size:13px; }
.grades small { display:block; font-weight:500; font-size:10.5px; opacity:.9; }
.disclaimer { background:#fff; border:1px solid var(--line); border-radius:14px; padding:18px 20px; font-size:12.5px; color:var(--soft); }
footer { text-align:center; color:var(--muted); font-size:12px; margin-top:34px; padding-top:16px; border-top:1px solid var(--line); }
@media (max-width: 820px) { .cover-grid { grid-template-columns:1fr; } .cover h1 { font-size:34px; }
  .figures { grid-template-columns:1fr 1fr; margin:16px 24px 0; } .sevstrip { grid-template-columns:repeat(3,1fr); } }
@media print { body { background:#fff; font-size:12px; } .cover { -webkit-print-color-adjust:exact; print-color-adjust:exact;
  break-after:page; min-height:100vh; } .figures { margin-top:20px; } .controls, nav.toc { display:none; }
  .finding, .card, table, .step { break-inside:avoid; } .finding { display:block !important; }
  .chip, .sevstrip div, .prio-head .code, .grades div, th { -webkit-print-color-adjust:exact; print-color-adjust:exact; } }
"""


def _trend_svg(points) -> str:
    w, h, left, bottom, top, right = 960, 230, 34, 26, 10, 10
    pw, ph = w - left - right, h - bottom - top
    out = [f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Risk score over time">']
    for lo, hi, fill, label in ((0, 25, "#dcfce7", "A"), (25, 45, "#e0f2fe", "B"), (45, 65, "#fef9c3", "C"),
                                (65, 85, "#ffedd5", "D/E"), (85, 100, "#fee2e2", "F")):
        y = top + ph * (1 - hi / 100.0)
        out.append(f'<rect x="{left}" y="{y:.1f}" width="{pw}" height="{ph * (hi - lo) / 100.0:.1f}" fill="{fill}"/>')
        out.append(f'<text x="{left + pw - 4}" y="{y + 12:.1f}" font-size="10" font-weight="700" fill="#94a3b8" '
                   f'text-anchor="end">{label}</text>')
    for v in (0, 25, 50, 75, 100):
        y = top + ph * (1 - v / 100.0)
        out.append(f'<text x="{left - 6}" y="{y + 3:.1f}" font-size="10" fill="#64748b" text-anchor="end">{v}</text>')
    n = len(points)
    same_day = len({(p["date"] or "")[:10] for p in points}) == 1
    xs = [left + pw * (i + 0.5) / n for i in range(n)]
    coords = [(x, top + ph * (1 - min(100, max(0, float(p["score"]))) / 100.0))
              for x, p in zip(xs, points) if p["score"] is not None]
    if len(coords) >= 2:
        out.append('<polyline fill="none" stroke="#4f46e5" stroke-width="2.5" stroke-linejoin="round" points="'
                   + " ".join(f"{x:.1f},{y:.1f}" for x, y in coords) + '"/>')
    for x, p in zip(xs, points):
        label = (p["date"] or "")[11:16] if same_day else (p["date"] or "")[5:10]
        out.append(f'<text x="{x:.1f}" y="{h - 8}" font-size="10" fill="#64748b" text-anchor="middle">{_e(label)}</text>')
        if p["score"] is None:
            out.append(f'<text x="{x:.1f}" y="{top + ph - 6:.1f}" font-size="10" fill="#94a3b8" text-anchor="middle">N/A</text>')
            continue
        y = top + ph * (1 - min(100, max(0, float(p["score"]))) / 100.0)
        col = _grade_hex(p["grade"])
        r = 6 if p["current"] else 4.5
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{col}" stroke="#fff" stroke-width="2">'
                   f'<title>{_e(p["date"])} · {_e(p["grade"])} · {p["score"]:g}</title></circle>')
        out.append(f'<text x="{x:.1f}" y="{y - 10:.1f}" font-size="11" font-weight="700" fill="{col}" '
                   f'text-anchor="middle">{_e(p["grade"])}</text>')
    out.append(f'<line x1="{left}" y1="{top + ph}" x2="{left + pw}" y2="{top + ph}" stroke="#cbd5e1"/></svg>')
    return "".join(out)


def _finding_card(f, index: str) -> str:
    from core.presentation import category_label, severity_of, tidy_text
    from reports.generator import _fmt_version, _get_raw_data

    sev = severity_of(f)
    rd = _get_raw_data(f)
    tags = ""
    if rd.get("kev_listed"):
        tags += '<span class="tag tag-kev">CISA KEV</span>'
    if rd.get("cve"):
        tags += f'<span class="tag tag-cve">{_e(rd["cve"])}</span>'
    meta = [f'<span><b>Severity</b> <span class="chip" style="--c:{SEV_HEX.get(sev)}">{sev.upper()}</span></span>',
            f"<span><b>Category</b> {_e(category_label(f.category))}</span>"]
    if isinstance(getattr(f, "confidence", None), (int, float)):
        meta.append(f"<span><b>Confidence</b> {round(f.confidence * 100)}%</span>")
    if rd.get("cvss_score"):
        meta.append(f"<span><b>CVSS</b> {_e(rd['cvss_score'])}</span>")
    if tags:
        meta.append(f"<span>{tags}</span>")
    desc = tidy_text(f.description)
    evidence = []
    if rd.get("detected_version"):
        fixed = _fmt_version(rd.get("patched_version"))
        target = (f"; fixed in <b>{_e(fixed)}</b>" if fixed else
                  f"; recommended version <b>{_e(rd['recommended_version'])}</b>" if rd.get("recommended_version") else "")
        evidence.append(f"Detected version <b>{_e(rd['detected_version'])}</b>{target}")
    if isinstance(rd.get("usernames"), list) and rd["usernames"]:
        evidence.append("Disclosed usernames: <b>" + _e(", ".join(str(u) for u in rd["usernames"][:20] if u)) + "</b>")
    if rd.get("header") and rd.get("value"):
        evidence.append(f"Header <b>{_e(rd['header'])}</b>: {_e(rd['value'])}")
    if rd.get("dmarc_record"):
        evidence.append(f"Record: <code>{_e(rd['dmarc_record'])}</code>")
    links = [getattr(f, "reference", None)] if getattr(f, "reference", None) else []
    links += [r for r in (rd.get("references") if isinstance(rd.get("references"), list) else []) if isinstance(r, str)][:2]
    search = _e(f"{f.title} {desc} {category_label(f.category)} {rd.get('cve') or ''}".lower())
    return (
        f'<article class="finding" style="--c:{SEV_HEX.get(sev)}" data-severity="{sev}" data-search="{search}">'
        f'<div class="f-top"><h4><em>{_e(index)}</em>{_e(f.title)}</h4><div class="f-meta">{"".join(meta)}</div></div>'
        f'<div class="f-body"><p><span class="lbl">Issue.</span> {_e(desc)}</p>'
        + (f'<p><span class="lbl">Evidence.</span> {"<br>".join(evidence)}</p>' if evidence else "")
        + f'<div class="mitigation"><span class="lbl">Mitigation.</span> '
          f'{_e(tidy_text(f.remediation) or "Follow the platform vendor's hardening guidance for this issue.")}</div>'
        + ('<div class="refs">References: ' + " · ".join(f'<a href="{_e(u)}" rel="noopener noreferrer">{_e(u)}</a>'
                                                       for u in links) + "</div>" if links else "")
        + "</div></article>"
    )


def build_html(scan, history=None) -> str:
    from core.presentation import category_label
    from core.scan_history import trend_label
    from reports.generator import GRADE_BANDS, _build_executive_summary_details, _report_context

    ctx = _report_context(scan, history)
    summary = ctx["summary"]
    counts = summary["counts"]
    state = summary["coverage"]["state"]
    exec_info = _build_executive_summary_details(scan, counts)
    inv = ctx["inventory"]
    hist = ctx.get("history") or {}
    grade = str(scan.grade or "N/A")
    graded = scan.score is not None and grade != "N/A"
    target = _e(scan.target_url)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    has_obs = bool(summary["observations"])

    # ---- cover
    change = hist.get("score_change_first") if hist else None
    if change is None:
        trend_v, trend_n, trend_cls = "Baseline", "future scans compare to this one", ""
    else:
        trend_v = ("−" if change < 0 else "+" if change > 0 else "±") + f"{abs(change):g}"
        trend_n = f"points since the first scan ({hist['first']['date']})"
        trend_cls = "good" if change < 0 else "bad" if change > 0 else ""
    cover = f"""
<header class="cover"><div class="cover-inner">
  <div class="brand">{brand.logo_svg(54, "cover")}<div><b>Sentinel<span>WP</span></b><small>Web &amp; Multi-CMS Security Sentinel</small></div></div>
  <div class="conf">CONFIDENTIAL</div>
  <div class="cover-grid">
    <div>
      <div class="kicker">SECURITY ASSESSMENT REPORT</div>
      <h1>{_e(report_title(inv).replace(" Assessment", ""))}<br>Assessment</h1>
      <div class="target">{target}</div>
      <div class="cover-meta">Scan of {_e(ctx['scan_date'])} · {_e(ctx['mode'])} mode · {_e(ctx['coverage_phrase'])} · report generated {generated}</div>
    </div>
    <div class="disc" style="--g:{_grade_hex(grade, graded)}"><b>{_e(grade)}</b><small>SECURITY GRADE</small></div>
  </div>
</div></header>
<div class="figures">
  <div class="figure"><div class="l">RISK SCORE</div><div class="v">{f"{float(scan.score):g}" if graded else "N/A"}</div><div class="n">0-100, lower is better</div></div>
  <div class="figure"><div class="l">TO FIX</div><div class="v">{summary['action_count']}</div><div class="n">{_e(", ".join(f"{counts[k]} {k}" for k in ("critical", "high", "medium", "low") if counts[k]) or "nothing to fix")}</div></div>
  <div class="figure"><div class="l">OBSERVATIONS</div><div class="v">{counts['info']}</div><div class="n">no action required</div></div>
  <div class="figure"><div class="l">SINCE FIRST SCAN</div><div class="v {trend_cls}">{_e(trend_v)}</div><div class="n">{_e(trend_n)}</div></div>
</div>"""

    sections = ["Executive summary", "Security posture over time", "Findings by priority", "Findings by category",
                INVENTORY_SECTION] + (["Observations"] if has_obs else []) + \
               ["Methodology and scoring", "Disclaimer"]
    toc = '<nav class="toc">' + "".join(f'<a href="#s{i}"><b>{i}</b>{_e(t)}</a>' for i, t in enumerate(sections, 1)) + "</nav>"

    def head(i, title, intro=""):
        return f'<section class="s" id="s{i}"><h2 class="t"><b>{i}</b>{_e(title)}</h2>' + \
               (f'<p class="intro">{intro}</p>' if intro else "")

    # ---- banner
    banner = ""
    if state == "unreachable":
        banner = ('<div class="banner unreachable"><b>Target unreachable.</b> No HTTP response came back during the '
                  'scan, so the site could not be assessed. No grade is given and previous findings were left unchanged.</div>')
    elif state == "partial":
        skipped = summary["coverage"].get("skipped_scanners") or []
        banner = ('<div class="banner"><b>Partial scan.</b> The target stopped answering during the scan, so some checks '
                  'did not complete and the score may understate the risk.'
                  + (f" Not run or cut short: {_e(', '.join(skipped))}." if skipped else "") + "</div>")

    # ---- 1 executive summary
    wp, tls, dom = inv["wordpress"], summary.get("tls"), summary.get("domain")
    facts = [(k, f'<span class="warn">{_e(v)}</span>' if warn else _e(v))
             for k, v, warn in verified_facts(inv, summary, ctx["coverage_label"], ctx["mode"])]
    strip = "".join(f'<div style="--c:{SEV_HEX[s]}"><b>{counts[s]}</b><span>{s.upper()}</span></div>'
                    for s in ("critical", "high", "medium", "low", "info"))
    plan_html = ""
    if exec_info["plan"]:
        steps = "".join(
            f'<li class="step" style="--c:{PRIORITY_HEX[s["key"]]}"><h4>{_e(s["title"])} <span>{_e(s["window"])}</span></h4>'
            f'<ul>{"".join(f"<li>{_e(t)}</li>" for t in s["items"])}'
            + (f'<li><i>and {s["more"]} more in section 3</i></li>' if s.get("more") else "") + "</ul></li>"
            for s in exec_info["plan"])
        plan_html = f'<h3 class="sub">Action plan</h3><ol class="plan">{steps}</ol>'
    s1 = (head(1, "Executive summary")
          + f'<div class="card posture" style="--p:{exec_info["color"]}"><h4>{exec_info["title"]}</h4><p>{exec_info["narrative"]}</p></div>'
          + f'<div class="sevstrip">{strip}</div><h3 class="sub">What we verified</h3><table>'
          + "".join(f'<tr><td class="k">{_e(k)}</td><td>{v}</td></tr>' for k, v in facts) + "</table>"
          + plan_html + "</section>")

    # ---- 2 over time
    s2 = head(2, "Security posture over time",
              "How the risk score of this site changed across its scans. Lower is better; the shaded bands are the grade ranges.")
    if not hist or hist.get("count", 0) <= 1:
        s2 += ('<div class="card"><b>Baseline assessment.</b> This is the first completed scan of this site: it is the '
               'reference point. Future scans will be compared with it, showing which issues were fixed, which are new '
               'and how the score and grade evolve.</div>')
    else:
        s2 += f'<div class="chart">{_trend_svg(hist["points"])}</div>'
        lines = []
        if hist.get("score_change_first") is None:
            lines.append("This scan could not reach the site, so it is not compared with the earlier scans listed below.")
        elif hist.get("first"):
            f0 = hist["first"]
            lines.append(f"Since the first {_e(hist.get('compared_mode') or '')} scan ({_e(f0['date'])}, grade <b>{_e(f0['grade'])}</b>, "
                         f"score {f0['score']:g}) the score has <b>{_e(trend_label(hist['score_change_first']))}</b>.")
        prev = hist.get("previous")
        if prev and hist.get("score_change_previous") is not None and prev.get("id") != (hist.get("first") or {}).get("id"):
            lines.append(f"Since the previous scan ({_e(prev['date'])}, grade {_e(prev['grade'])}) it has "
                         f"{_e(trend_label(hist['score_change_previous']))}.")
        if (hist.get("score_change_first") is not None and hist.get("compared_mode")
                and hist["compared_mode"] != getattr(scan, "scan_mode", None)):
            lines.append(f'<span class="warn">No earlier scan used the same mode: the comparison is with a '
                         f'{_e(hist["compared_mode"])} scan, which runs fewer checks.</span>')
        s2 += "".join(f'<p style="margin-top:10px">{line}</p>' for line in lines)
        new_label = ("New since the previous scan" if hist.get("compared_mode") == getattr(scan, "scan_mode", None)
                     else f"Not seen by the previous {hist.get('compared_mode')} scan (extra checks of this mode)")
        blocks = [
            ("Fixed since the first scan" if hist.get("resolution_confirmed") else "No longer seen (partial scan: not confirmed)",
             hist.get("resolved") or [], "#16a34a"),
            ("Improved", [f"{c['before']} → {c['after']}" for c in hist.get("changed") or []], "#0e7490"),
            (new_label, hist.get("new") or [], "#dc2626"),
            ("Reclassified as observations", hist.get("reclassified") or [], "#64748b"),
        ]
        cards = "".join(f'<div class="card" style="--c:{c}"><h4>{_e(t)} ({len(items)})</h4><ul>'
                        + "".join(f"<li>{_e(i)}</li>" for i in items[:15]) + "</ul></div>"
                        for t, items, c in blocks if items)
        cards += "" if hist.get("score_change_first") is None else (f'<div class="card" style="--c:#0f172a"><h4>Still open</h4><p>{hist.get("open_now", 0)} issue(s) to fix '
                  f'in this scan, {hist.get("persisting", 0)} already present in the first scan.</p></div>')
        s2 += f'<div class="progress">{cards}</div>'
        rows = "".join(
            f'<tr><td>{_e(p["date"])}</td><td>{_e(p["mode"])}</td><td>{f"{p["score"]:g}" if p["score"] is not None else "N/A"}</td>'
            f'<td><b style="color:{_grade_hex(p["grade"], p["score"] is not None)}">{_e(p["grade"])}</b></td>'
            f'<td>{"<b>this report</b>" if p["current"] else ""}</td></tr>' for p in reversed(hist["points"]))
        s2 += f'<h3 class="sub">Scan history</h3><table><tr><th>Date (UTC)</th><th>Mode</th><th>Score</th><th>Grade</th><th></th></tr>{rows}</table>'
    s2 += "</section>"

    # ---- 3 by priority
    s3 = head(3, "Findings by priority", "Every issue to fix, grouped by how soon it should be handled, with its "
                                         "category, the evidence collected and the recommended mitigation.")
    if ctx["priorities"]:
        tabs = '<button class="tab active" data-sev="all">All</button>' + "".join(
            f'<button class="tab" data-sev="{s}">{s.capitalize()} ({counts[s]})</button>'
            for s in ("critical", "high", "medium", "low") if counts[s])
        s3 += (f'<div class="controls"><div class="tabs">{tabs}</div>'
               '<input type="search" class="search" id="q" placeholder="Search findings..."></div>')
        for g in ctx["priorities"]:
            s3 += (f'<div class="prio-head" style="--c:{PRIORITY_HEX[g["key"]]}"><div class="code">{g["code"]}</div>'
                   f'<div><h3>{_e(g["title"])} <small>{_e(g["window"])} · {len(g["findings"])} finding(s)</small></h3>'
                   f'<p>{_e(PRIORITY_NOTES[g["key"]])}</p></div></div>')
            s3 += "".join(_finding_card(f, f"{g['code']}.{i}") for i, f in enumerate(g["findings"], 1))
    else:
        s3 += ('<div class="banner unreachable">No findings could be assessed: the target did not answer.</div>'
               if state == "unreachable" else
               '<div class="empty">Nothing to fix: no critical, high, medium or low findings.</div>')
    s3 += "</section>"

    # ---- 4 by category
    rows = ""
    for r in ctx["categories"]:
        bar = (f'<div class="bar"><i style="width:{r["share"]}%;background:{SEV_HEX.get(r["max_severity"])}"></i></div>'
               if r["share"] else '<span style="color:#94a3b8">—</span>')
        rows += (f'<tr><td class="k">{_e(r["label"])}</td><td>{r["to_fix"]}</td><td>{r["observations"]}</td>'
                 f'<td><span class="chip" style="--c:{SEV_HEX.get(r["max_severity"])}">{r["max_severity"].upper()}</span></td>'
                 f'<td><div style="display:flex;gap:8px;align-items:center">{bar}<span>{r["share"]}%</span></div></td></tr>')
    s4 = (head(4, "Findings by category", "Where the risk comes from: share of the risk score, issues to fix and observations per category.")
          + f'<table><tr><th>Category</th><th>To fix</th><th>Observations</th><th>Highest severity</th><th>Share of risk</th></tr>{rows}</table></section>')

    # ---- 5 inventory
    def vulns_html(vulns):
        if not vulns:
            return '<span class="ok">none known</span>'
        return "<br>".join(f'<b style="color:{SEV_HEX.get(v["severity"])}">{_e(v["id"])}</b>'
                           + (' <span class="tag tag-kev">KEV</span>' if v["kev"] else "")
                           + (f" — fixed in {_e(v['fixed_in'])}" if v["fixed_in"] else "") for v in vulns)

    status_cls = {"outdated": "bad", "version exposed": "warn", "version hidden": "ok"}
    s5 = head(5, INVENTORY_SECTION,
              "Components identified from the site's public pages, with the source of each version and the known "
              "vulnerabilities matched against it.")
    tech_rows = technology_rows(inv)
    if wp["detected"] or not tech_rows:
        s5 += ('<table><tr><th>WordPress core</th><th>Version</th><th>Detected from</th><th>Status</th><th>Known vulnerabilities</th></tr>'
               f'<tr><td class="k">WordPress{(" at " + _e(wp["path"])) if wp.get("path") else ""}</td><td>{_e(wp["version"] or ("hidden" if wp["detected"] else "-"))}</td>'
               f'<td>{_e((wp["source"] or "-").replace("_", " "))}</td>'
               f'<td><span class="{status_cls.get(wp["status"], "")}">{_e(wp["status"])}</span>'
               + (f'<br><small>latest branch {_e(wp["latest"])}</small>' if wp.get("latest") else "")
               + f'</td><td>{vulns_html(wp["vulns"]) if wp["detected"] else "-"}</td></tr></table>')
    if tech_rows:
        s5 += ('<h3 class="sub">Platform and technologies</h3><table><tr><th>Technology</th><th>Version</th>'
               '<th>Detected from</th><th>Status</th><th>Known vulnerabilities</th></tr>'
               + "".join(f'<tr><td class="k">{_e(r["kind"])}: {_e(r["name"])}</td><td>{_e(r["version"])}</td>'
                         f'<td>{_e(r["source"])}</td><td><span class="{"bad" if r["eol"] else ""}">{_e(r["status"])}</span></td>'
                         f'<td>{vulns_html(r["vulns"]) if r["vulns"] else "-"}</td></tr>' for r in tech_rows)
               + "</table>")

    def comp_table(title, items, empty):
        if not items:
            return f'<p class="intro" style="margin-top:12px">{empty}</p>'
        body = "".join(f'<tr><td class="k">{_e(i["slug"])}</td><td>{_e(i["version"] or "not published")}</td>'
                       f'<td>{_e(i["confidence"] or "-")}</td><td>{_e(i["source"] or "-")}</td><td>{vulns_html(i["vulns"])}</td></tr>'
                       for i in items)
        return (f'<h3 class="sub">{title}s</h3><table><tr><th>{title}</th><th>Version</th><th>Confidence</th>'
                f'<th>Detected from</th><th>Known vulnerabilities</th></tr>{body}</table>')

    s5 += comp_table("Theme", inv["themes"], "No theme identified from the public pages.")
    s5 += comp_table("Plugin", inv["plugins"], "No plugin identified from the public pages.")
    s5 += ('<p class="intro" style="margin-top:8px">A plugin is listed when the site\'s pages load its files or name it in '
           'a generator tag; plugins that add nothing to public pages cannot be seen without an authorized active scan. '
           '"not published" means the site does not reveal the version, which is good practice.</p>')
    env = [("Web server", inv.get("server") or "not disclosed"), ("Web application firewall", inv.get("waf") or "not checked")]
    if tls:
        env.append(("TLS", f"{tls.get('protocol')} · {tls.get('cipher') or ''} · certificate by {tls.get('issuer') or '-'} "
                           f"until {tls.get('not_after') or '-'}"))
    env += [("SPF", inv["email"].get("spf") or "missing"), ("DMARC policy", inv["email"].get("dmarc") or "missing")]
    if dom:
        env.append(("Domain registration", f"{dom.get('registrar') or '-'}"
                                           + (f", expires {dom['expires']} ({dom['days_left']} day{'' if dom['days_left'] == 1 else 's'})" if dom.get("expires") else "")))
    s5 += ('<h3 class="sub">Hosting and configuration</h3><table>'
           + "".join(f'<tr><td class="k">{_e(k)}</td><td>{_e(v)}</td></tr>' for k, v in env) + "</table></section>")

    # ---- 6 observations
    n = 6
    s6 = ""
    if has_obs:
        rows = "".join(f'<tr><td class="k">{_e(f.title)}</td><td>{_e(f.description or "")}</td>'
                       f'<td style="color:#64748b;white-space:nowrap">{_e(category_label(f.category))}</td></tr>'
                       for f in summary["observations"])
        s6 = (head(6, "Observations", "Detected technologies, passed checks and scan notes. They do not count towards "
                                      "the risk score and need no action.")
              + f'<table><tr><th>Observation</th><th>Detail</th><th>Category</th></tr>{rows}</table></section>')
        n = 7

    # ---- methodology + disclaimer
    grades = "".join(f'<div style="--c:{_grade_hex(g)}">{g}<small>{lo}-{hi}</small></div>' for g, lo, hi in GRADE_BANDS)
    s7 = (head(n, "Methodology and scoring")
          + f'<div class="card"><p>{_e(ctx["mode_note"])}</p><h3 class="sub">Checks performed in this mode</h3><ul style="margin-left:18px">'
          + "".join(f"<li>{_e(i)}</li>" for i in ctx["mode_checks"]) + "</ul>"
          + '<h3 class="sub">Risk score and grade</h3><p>Each finding to fix adds risk according to its severity, its '
            'confidence and its category; repeated findings of one category count with diminishing weight, and '
            'observations count zero. The total is normalised to 0-100 (lower is better) and mapped to a grade. A scan '
            'that cannot reach the site gets no score (N/A) instead of a misleading good grade.</p>'
          + f'<div class="grades">{grades}</div>'
          + '<h3 class="sub">Priorities</h3><p><b>P1</b> (48 hours): critical issues and vulnerabilities in the CISA Known '
            'Exploited Vulnerabilities catalog. <b>P2</b> (7 days): high severity. <b>P3</b> (14 days): outdated or '
            'vulnerable software. <b>P4</b> (30 days): configuration hardening.</p></div></section>')
    s8 = head(n + 1, "Disclaimer") + f'<div class="disclaimer">{_e(ctx["disclaimer"])}</div></section>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Security report - {target}</title>
<style>{CSS}</style>
</head>
<body>
{cover}
<div class="page">
{banner}
{toc}
{s1}{s2}{s3}{s4}{s5}{s6}{s7}{s8}
<footer>Generated by SentinelWP v{SENTINELWP_VERSION} on {generated}. Findings reflect what the scanner could observe from the internet at scan time.</footer>
</div>
<script>
(function () {{
  var sev = 'all';
  var q = document.getElementById('q');
  function apply() {{
    var text = q ? q.value.toLowerCase() : '';
    document.querySelectorAll('.finding').forEach(function (card) {{
      var ok = (sev === 'all' || card.dataset.severity === sev) && (card.dataset.search || '').indexOf(text) !== -1;
      card.style.display = ok ? '' : 'none';
    }});
  }}
  document.querySelectorAll('.tab').forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      document.querySelectorAll('.tab').forEach(function (b) {{ b.classList.remove('active'); }});
      btn.classList.add('active'); sev = btn.dataset.sev; apply();
    }});
  }});
  if (q) q.addEventListener('input', apply);
}})();
</script>
</body>
</html>"""
