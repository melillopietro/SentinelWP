"""PDF security report.

Layout:
  cover          logo, target, grade, key figures, confidentiality
  1 Executive summary       posture, key figures, narrative, verified facts
  2 Posture over time       score chart, scan history, progress since the first scan
  3 Findings by priority    P1..P4, each finding with category, evidence and mitigation
  4 Findings by category
  5 Technology stack & software inventory
  6 Observations
  7 Methodology and scoring
  8 Disclaimer

All facts come from reports.generator._report_context (core.presentation and
core.scan_history), shared with the HTML and Excel reports.
"""
from __future__ import annotations

import html
import io
import re
from datetime import datetime, timezone

from reportlab.graphics.shapes import Drawing, Line, PolyLine, Rect, String, Circle
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from core import brand
from core.version import __version__ as SENTINELWP_VERSION
from core.presentation import INVENTORY_SECTION, report_title, technology_rows, verified_facts

PAGE_W, PAGE_H = A4
MARGIN = 2.0 * cm
CONTENT_W = PAGE_W - 2 * MARGIN

NAVY = colors.HexColor("#0f172a")
INK = colors.HexColor("#1e293b")
SOFT = colors.HexColor("#475569")
MUTED = colors.HexColor("#64748b")
LINE = colors.HexColor("#e2e8f0")
PANEL = colors.HexColor("#f8fafc")
ACCENT = colors.HexColor("#4f46e5")
CYAN = colors.HexColor(brand.BRAND_TO)
INDIGO = colors.HexColor(brand.BRAND_FROM)

SEV_HEX = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#64748b"}
GRADE_HEX = {"A": "#16a34a", "B": "#0e7490", "C": "#d97706", "D": "#ea580c", "E": "#dc2626", "F": "#dc2626"}
PRIORITY_HEX = {"urgent": SEV_HEX["critical"], "high": SEV_HEX["high"], "software": SEV_HEX["medium"],
                "hardening": SEV_HEX["low"]}


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _grade_hex(grade: str, graded: bool) -> str:
    return GRADE_HEX.get((grade or "")[:1], "#94a3b8") if graded else "#94a3b8"


# ---------------------------------------------------------------- brand mark
def _svg_path(c, d: str):
    """Absolute M/L/V/C/Z path data (the subset brand.py uses) to a ReportLab path."""
    p = c.beginPath()
    tokens = re.findall(r"[MLVCZ]|-?\d+(?:\.\d+)?", d)
    i, cmd, x, y = 0, None, 0.0, 0.0
    while i < len(tokens):
        t = tokens[i]
        if t in "MLVCZ":
            cmd = t
            i += 1
            if cmd == "Z":
                p.close()
            continue
        if cmd == "M":
            x, y = float(tokens[i]), float(tokens[i + 1])
            p.moveTo(x, y)
            i += 2
        elif cmd == "L":
            x, y = float(tokens[i]), float(tokens[i + 1])
            p.lineTo(x, y)
            i += 2
        elif cmd == "V":
            y = float(tokens[i])
            p.lineTo(x, y)
            i += 1
        elif cmd == "C":
            vals = [float(v) for v in tokens[i:i + 6]]
            p.curveTo(*vals)
            x, y = vals[4], vals[5]
            i += 6
        else:
            i += 1
    return p


def draw_logo(c, x: float, y: float, size: float):
    """Brand mark with its bottom-left corner at (x, y)."""
    c.saveState()
    c.translate(x, y + size)
    c.scale(size / 48.0, -size / 48.0)
    shield = _svg_path(c, brand.SHIELD)
    c.saveState()
    c.clipPath(shield, stroke=0, fill=0)
    c.linearGradient(8, 3, 40, 45, (INDIGO, CYAN), extend=True)
    c.restoreState()
    c.setFillColor(colors.HexColor(brand.BRAND_INK))
    c.drawPath(_svg_path(c, brand.SHIELD_INNER), stroke=0, fill=1)
    c.setStrokeColor(colors.HexColor("#60b4f6"))
    c.setLineWidth(2.2)
    c.setLineJoin(1)
    c.drawPath(_svg_path(c, brand.EYE), stroke=1, fill=0)
    iris = c.beginPath()
    iris.circle(24, 24, 4.8)
    c.saveState()
    c.clipPath(iris, stroke=0, fill=0)
    c.linearGradient(19, 19, 29, 29, (INDIGO, CYAN), extend=True)
    c.restoreState()
    c.setFillColor(colors.HexColor(brand.BRAND_INK))
    c.circle(24, 24, 2, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.circle(25.7, 22.3, 0.95, stroke=0, fill=1)
    c.restoreState()


# ---------------------------------------------------------------- page chrome
class _ReportCanvas(rl_canvas.Canvas):
    """Two-pass canvas: 'Page X of Y', running header and footer (not on the cover)."""

    target = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for state in self._pages:
            self.__dict__.update(state)
            if self._pageNumber > 1:
                self._decorate(total)
            super().showPage()
        super().save()

    def _decorate(self, total):
        self.saveState()
        draw_logo(self, MARGIN, PAGE_H - 1.45 * cm, 0.55 * cm)
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(INK)
        self.drawString(MARGIN + 0.75 * cm, PAGE_H - 1.2 * cm, "SentinelWP")
        self.setFont("Helvetica", 8)
        self.setFillColor(MUTED)
        self.drawString(MARGIN + 2.45 * cm, PAGE_H - 1.2 * cm, "Security Assessment")
        self.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.2 * cm, self.target[:70])
        self.setStrokeColor(LINE)
        self.setLineWidth(0.6)
        self.line(MARGIN, PAGE_H - 1.6 * cm, PAGE_W - MARGIN, PAGE_H - 1.6 * cm)
        self.line(MARGIN, 1.6 * cm, PAGE_W - MARGIN, 1.6 * cm)
        self.drawString(MARGIN, 1.1 * cm, f"Confidential · SentinelWP v{SENTINELWP_VERSION}")
        self.drawRightString(PAGE_W - MARGIN, 1.1 * cm, f"Page {self._pageNumber} of {total}")
        self.restoreState()


def _draw_cover(c, scan, ctx, exec_info):
    summary = ctx["summary"]
    counts = summary["counts"]
    state = summary["coverage"]["state"]
    grade = str(scan.grade or "N/A")
    graded = scan.score is not None and grade != "N/A"
    top = PAGE_H * 0.47

    c.saveState()
    # Navy hero with a soft gradient and faint concentric shields.
    c.setFillColor(NAVY)
    c.rect(0, top, PAGE_W, PAGE_H - top, stroke=0, fill=1)
    hero = c.beginPath()
    hero.rect(0, top, PAGE_W, PAGE_H - top)
    c.saveState()
    c.clipPath(hero, stroke=0, fill=0)
    c.linearGradient(0, PAGE_H, PAGE_W, top, (colors.HexColor("#0f172a"), colors.HexColor("#1e1b4b")),
                     extend=True)
    c.setStrokeColor(colors.Color(0.51, 0.55, 0.97, alpha=0.10))
    for i, size in enumerate((15 * cm, 11 * cm, 7.5 * cm)):
        c.saveState()
        c.translate(PAGE_W - 6.2 * cm - size / 2, top + 3.4 * cm - size * 0.1)
        c.scale(size / 48.0, -size / 48.0)
        c.translate(0, -48)
        c.setLineWidth(1.2 * 48.0 / size)
        c.drawPath(_svg_path(c, brand.SHIELD), stroke=1, fill=0)
        c.restoreState()
    c.restoreState()
    # Gradient rule under the hero.
    rule = c.beginPath()
    rule.rect(0, top - 4, PAGE_W, 4)
    c.saveState()
    c.clipPath(rule, stroke=0, fill=0)
    c.linearGradient(0, top, PAGE_W, top, (INDIGO, CYAN), extend=True)
    c.restoreState()

    # Brand
    draw_logo(c, MARGIN, PAGE_H - 3.1 * cm, 1.35 * cm)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 17)
    c.drawString(MARGIN + 1.75 * cm, PAGE_H - 2.35 * cm, "Sentinel")
    c.setFillColor(CYAN)
    c.drawString(MARGIN + 1.75 * cm + c.stringWidth("Sentinel", "Helvetica-Bold", 17), PAGE_H - 2.35 * cm, "WP")
    c.setFillColor(colors.HexColor("#94a3b8"))
    c.setFont("Helvetica", 9)
    c.drawString(MARGIN + 1.75 * cm, PAGE_H - 2.85 * cm, "Web & Multi-CMS Security Sentinel")
    c.setFont("Helvetica-Bold", 8)
    c.setFillColor(colors.HexColor("#fbbf24"))
    c.drawRightString(PAGE_W - MARGIN, PAGE_H - 2.35 * cm, "CONFIDENTIAL")

    # Title block
    c.setFillColor(colors.HexColor("#a5b4fc"))
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, PAGE_H - 7.0 * cm, "SECURITY ASSESSMENT REPORT")
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 30)
    c.drawString(MARGIN, PAGE_H - 8.3 * cm, report_title(ctx["inventory"]).replace(" Assessment", ""))
    c.drawString(MARGIN, PAGE_H - 9.5 * cm, "Assessment")
    target = str(scan.target_url)
    size = 17 if len(target) < 38 else 13
    c.setFont("Helvetica", size)
    c.setFillColor(CYAN)
    c.drawString(MARGIN, PAGE_H - 10.9 * cm, target[:64])
    c.setFont("Helvetica", 10)
    c.setFillColor(colors.HexColor("#cbd5e1"))
    c.drawString(MARGIN, PAGE_H - 11.8 * cm,
                 f"Scan of {ctx['scan_date']}  ·  {ctx['mode']} mode  ·  {ctx['coverage_phrase']}")

    # Grade disc
    gx, gy, gr = PAGE_W - MARGIN - 2.4 * cm, top + 2.9 * cm, 2.0 * cm
    ghex = _grade_hex(grade, graded)
    c.setFillColor(colors.white)
    c.circle(gx, gy, gr + 0.18 * cm, stroke=0, fill=1)
    c.setStrokeColor(colors.HexColor(ghex))
    c.setLineWidth(5)
    c.circle(gx, gy, gr - 0.05 * cm, stroke=1, fill=0)
    c.setFillColor(colors.HexColor(ghex))
    c.setFont("Helvetica-Bold", 34 if len(grade) < 3 else 24)
    c.drawCentredString(gx, gy - 0.35 * cm, grade)
    c.setFont("Helvetica", 7.5)
    c.setFillColor(MUTED)
    c.drawCentredString(gx, gy - 1.1 * cm, "SECURITY GRADE")

    # Key figures under the hero
    y = top - 2.6 * cm
    hist = ctx.get("history") or {}
    trend = ""
    if hist and hist.get("score_change_first") is not None:
        ch = hist["score_change_first"]
        trend = ("improved " if ch < 0 else "worsened " if ch > 0 else "") + (f"{abs(ch):g} pts" if ch else "unchanged")
    figures = [
        ("RISK SCORE", f"{float(scan.score):g}" if graded else "N/A", "0-100, lower is better"),
        ("TO FIX", str(summary["action_count"]),
         " · ".join(f"{counts[k]} {a}" for k, a in (("critical", "crit"), ("high", "high"), ("medium", "med"), ("low", "low")) if counts[k]) or "nothing to fix"),
        ("OBSERVATIONS", str(counts["info"]), "no action required"),
        ("SINCE FIRST SCAN", trend or "baseline", (f"first scan {hist['first']['date']}" if hist and hist.get("first")
                                                   else "future scans compare to this one")),
    ]
    col = CONTENT_W / 4
    for i, (label, value, note) in enumerate(figures):
        x = MARGIN + i * col
        c.setFont("Helvetica-Bold", 7.5)
        c.setFillColor(MUTED)
        c.drawString(x, y + 1.2 * cm, label)
        c.setFont("Helvetica-Bold", 22 if len(value) < 9 else 13)
        c.setFillColor(NAVY)
        c.drawString(x, y + 0.25 * cm, value)
        c.setFont("Helvetica", 7.5)
        c.setFillColor(SOFT)
        c.drawString(x, y - 0.3 * cm, note[:34])
    c.setStrokeColor(LINE)
    c.line(MARGIN, y - 0.9 * cm, PAGE_W - MARGIN, y - 0.9 * cm)

    # Posture line
    c.setFillColor(colors.HexColor(exec_info["color"]))
    c.roundRect(MARGIN, y - 2.25 * cm, 0.18 * cm, 0.9 * cm, 1, stroke=0, fill=1)
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN + 0.45 * cm, y - 1.65 * cm, exec_info["title"])
    c.setFont("Helvetica", 8.5)
    c.setFillColor(SOFT)
    inv = ctx["inventory"]
    stack = summary["stack"]
    if inv["wordpress"]["detected"] or not inv.get("platform"):
        tail = f"{len(inv['plugins'])} plugin(s) and {len(inv['themes'])} theme(s) identified"
    else:
        tail = f"{len(inv.get('extensions') or [])} extension(s) identified"
    c.drawString(MARGIN + 0.45 * cm, y - 2.1 * cm, f"{stack['main'][:60]}  ·  {tail}")

    # Top priorities (or a clean bill of health)
    plan = exec_info.get("plan") or []
    py = y - 3.2 * cm
    c.setFont("Helvetica-Bold", 7.5)
    c.setFillColor(MUTED)
    c.drawString(MARGIN, py, "TOP PRIORITIES" if plan else "STATUS")
    py -= 0.55 * cm
    if plan:
        lines = []
        for step in plan:
            for item in step["items"]:
                lines.append((step, item))
        for step, item in lines[:5]:
            hexc = PRIORITY_HEX.get(step["key"], "#4f46e5")
            code = {"urgent": "P1", "high": "P2", "software": "P3", "hardening": "P4"}.get(step["key"], "")
            c.setFillColor(colors.HexColor(hexc))
            c.roundRect(MARGIN, py - 0.12 * cm, 0.75 * cm, 0.42 * cm, 2, stroke=0, fill=1)
            c.setFillColor(colors.white)
            c.setFont("Helvetica-Bold", 7)
            c.drawCentredString(MARGIN + 0.375 * cm, py, code)
            c.setFillColor(INK)
            c.setFont("Helvetica", 9)
            text = str(item)
            while c.stringWidth(text, "Helvetica", 9) > CONTENT_W - 4.5 * cm and len(text) > 10:
                text = text[:-2]
            if text != str(item):
                text = text.rstrip() + "..."
            c.drawString(MARGIN + 1.0 * cm, py, text)
            c.setFillColor(MUTED)
            c.setFont("Helvetica", 7.5)
            c.drawRightString(PAGE_W - MARGIN, py, step["window"])
            py -= 0.62 * cm
        extra = sum(len(s["items"]) + s.get("more", 0) for s in plan) - min(5, len(lines))
        if extra > 0:
            c.setFont("Helvetica-Oblique", 8)
            c.setFillColor(MUTED)
            c.drawString(MARGIN + 1.0 * cm, py, f"and {extra} more in section 3")
    elif state != "unreachable":
        c.setFont("Helvetica", 9)
        c.setFillColor(INK)
        c.drawString(MARGIN, py, "No critical, high, medium or low issues found. Keep scanning on a schedule.")
    else:
        c.setFont("Helvetica", 9)
        c.setFillColor(INK)
        c.drawString(MARGIN, py, "The site did not answer: check that it is online and scan again.")

    # Meta footer
    meta = [("Scan ID", str(scan.id)[:8]), ("Scan date", ctx["scan_date"]),
            ("Report generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
            ("Scanner", f"SentinelWP v{SENTINELWP_VERSION}")]
    by = 3.1 * cm
    for i, (label, value) in enumerate(meta):
        x = MARGIN + i * col
        c.setFont("Helvetica-Bold", 7)
        c.setFillColor(MUTED)
        c.drawString(x, by + 0.45 * cm, label.upper())
        c.setFont("Helvetica", 8.5)
        c.setFillColor(INK)
        c.drawString(x, by, value)
    c.setFont("Helvetica", 7)
    c.setFillColor(MUTED)
    c.drawString(MARGIN, 1.6 * cm, "Confidential: intended for the site owner and the people they choose to share it "
                                   "with. See the disclaimer at the end of the report.")
    c.restoreState()


# ---------------------------------------------------------------- styles
def _styles():
    base = getSampleStyleSheet()["Normal"]
    s = {
        "h1": ParagraphStyle("H1", parent=base, fontName="Helvetica-Bold", fontSize=17, leading=21,
                             textColor=NAVY, spaceBefore=20, spaceAfter=10),
        "h2": ParagraphStyle("H2", parent=base, fontName="Helvetica-Bold", fontSize=12, leading=15,
                             textColor=NAVY, spaceBefore=12, spaceAfter=6),
        "body": ParagraphStyle("Body", parent=base, fontName="Helvetica", fontSize=9, leading=13.2, textColor=INK),
        "small": ParagraphStyle("Small", parent=base, fontName="Helvetica", fontSize=8, leading=11, textColor=INK),
        "muted": ParagraphStyle("Muted", parent=base, fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
        "label": ParagraphStyle("Label", parent=base, fontName="Helvetica-Bold", fontSize=6.8, leading=9,
                                textColor=MUTED),
        "cellh": ParagraphStyle("CellH", parent=base, fontName="Helvetica-Bold", fontSize=7.5, leading=9.5,
                                textColor=colors.white),
        "cell": ParagraphStyle("Cell", parent=base, fontName="Helvetica", fontSize=8, leading=10.8, textColor=INK),
        "cellb": ParagraphStyle("CellB", parent=base, fontName="Helvetica-Bold", fontSize=8, leading=10.8,
                                textColor=INK),
        "big": ParagraphStyle("Big", parent=base, fontName="Helvetica-Bold", fontSize=18, leading=21, textColor=NAVY),
        "toc": ParagraphStyle("Toc", parent=base, fontName="Helvetica", fontSize=10, leading=17, textColor=INK),
    }
    s["h1"].keepWithNext = True
    s["h2"].keepWithNext = True
    return s


def _section(story, st, number: int, title: str, intro: str = ""):
    story.append(CondPageBreak(5 * cm))
    story.append(Paragraph(f"<font color='#4f46e5'>{number}</font>&nbsp;&nbsp;{_e(title)}", st["h1"]))
    if intro:
        story.append(Paragraph(intro, st["muted"]))
        story.append(Spacer(1, 6))


def _table(rows, widths, header=True, zebra=True, extra=None, head_bg=NAVY):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), head_bg))
    if zebra:
        style.append(("ROWBACKGROUNDS", (0, 1 if header else 0), (-1, -1), [colors.white, PANEL]))
    t.setStyle(TableStyle(style + (extra or [])))
    return t


def _chip(text: str, hex_color: str) -> str:
    return f"<font color='{hex_color}'><b>{_e(text)}</b></font>"


# ---------------------------------------------------------------- chart
def _trend_chart(points, width: float, height: float) -> Drawing:
    """Risk score per scan over the grade bands (lower is better)."""
    d = Drawing(width, height)
    left, bottom, right, top = 28, 22, 8, 8
    pw, ph = width - left - right, height - bottom - top
    bands = [(0, 25, "#dcfce7", "A"), (25, 45, "#e0f2fe", "B"), (45, 65, "#fef9c3", "C"),
             (65, 85, "#ffedd5", "D/E"), (85, 100, "#fee2e2", "F")]
    for lo, hi, hexc, label in bands:
        y0 = bottom + ph * lo / 100.0
        d.add(Rect(left, y0, pw, ph * (hi - lo) / 100.0, fillColor=colors.HexColor(hexc), strokeColor=None))
        d.add(String(left + pw - 2, y0 + 2, label, fontName="Helvetica-Bold", fontSize=6,
                     fillColor=colors.HexColor("#94a3b8"), textAnchor="end"))
    for v in (0, 25, 50, 75, 100):
        y = bottom + ph * v / 100.0
        d.add(String(left - 4, y - 2.5, str(v), fontName="Helvetica", fontSize=6.5, fillColor=MUTED,
                     textAnchor="end"))
    n = len(points)
    xs = [left + (pw * (i + 0.5) / n) for i in range(n)]
    same_day = len({(p["date"] or "")[:10] for p in points}) == 1
    tick = (lambda p: (p["date"] or "")[11:16]) if same_day else (lambda p: (p["date"] or "")[5:10])
    line_pts = []
    for x, p in zip(xs, points):
        if p["score"] is not None:
            line_pts.extend([x, bottom + ph * min(100, max(0, float(p["score"]))) / 100.0])
    if len(line_pts) >= 4:
        d.add(PolyLine(line_pts, strokeColor=ACCENT, strokeWidth=1.8))
    for i, (x, p) in enumerate(zip(xs, points)):
        if p["score"] is None:
            d.add(String(x, bottom + 3, "N/A", fontName="Helvetica", fontSize=6, fillColor=MUTED, textAnchor="middle"))
        else:
            y = bottom + ph * min(100, max(0, float(p["score"]))) / 100.0
            col = colors.HexColor(_grade_hex(p["grade"], True))
            d.add(Circle(x, y, 3.6 if p["current"] else 2.6, fillColor=col, strokeColor=colors.white,
                         strokeWidth=1))
            d.add(String(x, y + 5.5, p["grade"], fontName="Helvetica-Bold", fontSize=6.5, fillColor=col,
                         textAnchor="middle"))
        if n <= 12:
            d.add(String(x, bottom - 9, tick(p), fontName="Helvetica",
                         fontSize=6, fillColor=MUTED, textAnchor="middle"))
    d.add(Line(left, bottom, left + pw, bottom, strokeColor=colors.HexColor("#cbd5e1"), strokeWidth=0.6))
    return d


# ---------------------------------------------------------------- sections
def _executive(story, st, scan, ctx, exec_info):
    summary = ctx["summary"]
    counts = summary["counts"]
    _section(story, st, 1, "Executive summary")
    box = Table([[Paragraph(f"<font color='{exec_info['color']}'><b>{exec_info['title']}</b></font>", st["cellb"])],
                 [Paragraph(exec_info["narrative"], st["body"])]], colWidths=[CONTENT_W])
    box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(exec_info["bg_pdf"])),
        ("LINEBEFORE", (0, 0), (0, -1), 3.5, colors.HexColor(exec_info["color"])),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(box)
    story.append(Spacer(1, 10))

    # Severity strip
    names = ("critical", "high", "medium", "low", "info")
    head = [Paragraph(f"<para alignment='center'><b>{n.upper()}</b></para>", st["cellh"]) for n in names]
    vals = [Paragraph(f"<para alignment='center'><font size='14'><b>{counts[n]}</b></font></para>", st["cell"])
            for n in names]
    strip = Table([head, vals], colWidths=[CONTENT_W / 5] * 5)
    strip.setStyle(TableStyle([("BACKGROUND", (i, 0), (i, 0), colors.HexColor(SEV_HEX[n])) for i, n in enumerate(names)]
                              + [("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 1), (-1, 1), 0.5, LINE),
                                 ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    story.append(strip)
    story.append(Spacer(1, 10))

    # Verified facts
    inv = ctx["inventory"]
    facts = [(k, f"<font color='#d97706'><b>{_e(v)}</b></font>" if warn else _e(v))
             for k, v, warn in verified_facts(inv, summary, ctx["coverage_label"], ctx["mode"])]
    rows = [[Paragraph(f"<b>{_e(k)}</b>", st["cell"]), Paragraph(v, st["cell"])] for k, v in facts]
    story.append(Paragraph("What we verified", st["h2"]))
    story.append(_table(rows, [3.6 * cm, CONTENT_W - 3.6 * cm], header=False))

    if exec_info["plan"]:
        story.append(Paragraph("Action plan", st["h2"]))
        rows = []
        style = []
        for i, step in enumerate(exec_info["plan"]):
            hexc = PRIORITY_HEX.get(step["key"], "#4f46e5")
            items = "<br/>".join(f"&bull; {_e(t)}" for t in step["items"])
            if step.get("more"):
                items += f"<br/><font color='#64748b'><i>and {step['more']} more (section 3)</i></font>"
            rows.append([Paragraph(f"<font color='{hexc}'><b>{_e(step['title'])}</b></font><br/>"
                                   f"<font size='7' color='#64748b'>{_e(step['window'].upper())}</font>", st["cell"]),
                         Paragraph(items, st["cell"])])
            style.append(("LINEBEFORE", (0, i), (0, i), 3, colors.HexColor(hexc)))
        story.append(_table(rows, [4.2 * cm, CONTENT_W - 4.2 * cm], header=False, zebra=False, extra=style))


def _over_time(story, st, scan, ctx):
    hist = ctx.get("history")
    _section(story, st, 2, "Security posture over time",
             "How the risk score of this site changed across its scans. Lower is better; the shaded bands are the "
             "grade ranges.")
    if not hist or hist.get("count", 0) <= 1 or not hist.get("points"):
        story.append(Paragraph(
            "<b>Baseline assessment.</b> This is the first completed scan of this site: it is the reference point. "
            "Future scans will be compared with it, showing which issues were fixed, which are new and how the "
            "score and grade evolve.", st["body"]))
        return
    story.append(_trend_chart(hist["points"], CONTENT_W, 5.2 * cm))
    story.append(Spacer(1, 8))

    from core.scan_history import trend_label
    first, prev = hist.get("first"), hist.get("previous")
    lines = []
    if hist.get("score_change_first") is None:
        lines.append("This scan could not reach the site, so it is not compared with the earlier scans listed below.")
        first = prev = None
    if first:
        lines.append(f"Since the first {_e(hist.get('compared_mode') or '')} scan ({_e(first['date'])}, grade "
                     f"<b>{_e(first['grade'])}</b>, score {first['score']:g}) the score has "
                     f"<b>{_e(trend_label(hist['score_change_first']))}</b>.")
    if prev and prev.get("id") != (first or {}).get("id"):
        lines.append(f"Since the previous scan ({_e(prev['date'])}, grade {_e(prev['grade'])}) it has "
                     f"{_e(trend_label(hist['score_change_previous']))}.")
    if first and hist.get("compared_mode") and hist.get("compared_mode") != getattr(scan, "scan_mode", None):
        lines.append("<font color='#b45309'>No earlier scan used the same mode: the comparison is with a "
                     f"{_e(hist['compared_mode'])} scan, which runs fewer checks.</font>")
    for line in lines:
        story.append(Paragraph(line, st["body"]))
    story.append(Spacer(1, 6))

    resolved_label = "Fixed since the first scan" if hist.get("resolution_confirmed") else \
        "No longer seen (the scan was partial: not confirmed as fixed)"
    new_label = ("New since the previous scan" if hist.get("compared_mode") == getattr(scan, "scan_mode", None)
                 else f"Not seen by the previous {hist.get('compared_mode')} scan (extra checks of this mode)")
    blocks = [
        (resolved_label, hist.get("resolved") or [], "#16a34a"),
        ("Improved", [f"{c['before']} → {c['after']}" for c in hist.get("changed") or []], "#0e7490"),
        (new_label, hist.get("new") or [], "#dc2626"),
        ("Reclassified as observations (scanner update, not a site change)", hist.get("reclassified") or [],
         "#64748b"),
    ]
    rows = []
    for title, items, hexc in blocks:
        if items:
            rows.append([Paragraph(f"<font color='{hexc}'><b>{_e(title)}</b></font> ({len(items)})", st["cell"]),
                         Paragraph("<br/>".join(f"&bull; {_e(t)}" for t in items[:12])
                                   + (f"<br/>... and {len(items) - 12} more" if len(items) > 12 else ""), st["cell"])])
    if hist.get("score_change_first") is not None:
        rows.append([Paragraph("<b>Still open</b>", st["cell"]),
                     Paragraph(f"{hist.get('open_now', 0)} issue(s) to fix in this scan, {hist.get('persisting', 0)} "
                               "of them already present in the first scan", st["cell"])])
    if rows:
        story.append(_table(rows, [5.2 * cm, CONTENT_W - 5.2 * cm], header=False))

    story.append(Paragraph("Scan history", st["h2"]))
    rows = [[Paragraph(h, st["cellh"]) for h in ("Date (UTC)", "Mode", "Score", "Grade", "")]]
    for p in reversed(hist["points"]):
        g = p["grade"]
        rows.append([Paragraph(_e(p["date"]), st["cell"]), Paragraph(_e(p["mode"]), st["cell"]),
                     Paragraph(f"{p['score']:g}" if p["score"] is not None else "N/A", st["cell"]),
                     Paragraph(_chip(g, _grade_hex(g, p["score"] is not None)), st["cell"]),
                     Paragraph("<b>this report</b>" if p["current"] else "", st["muted"])])
    story.append(_table(rows, [4.2 * cm, 3.0 * cm, 2.4 * cm, 2.4 * cm, CONTENT_W - 12.0 * cm]))
    if hist.get("count", 0) > len(hist["points"]):
        story.append(Paragraph(f"Showing the last {len(hist['points'])} of {hist['count']} scans.", st["muted"]))


def _finding_block(f, st, index: str):
    from core.presentation import category_label, severity_of, tidy_text
    from reports.generator import _fmt_version, _get_raw_data

    sev = severity_of(f)
    rd = _get_raw_data(f)
    hexc = SEV_HEX.get(sev, "#64748b")
    tags = []
    if rd.get("kev_listed"):
        tags.append("<font color='#dc2626'><b>CISA KEV</b></font>")
    if rd.get("cve"):
        tags.append(f"<font color='#2563eb'><b>{_e(rd['cve'])}</b></font>")
    if rd.get("cvss_score"):
        tags.append(f"CVSS <b>{_e(rd['cvss_score'])}</b>")
    conf = getattr(f, "confidence", None)
    meta = [f"<b>Severity</b> {_chip(sev.upper(), hexc)}", f"<b>Category</b> {_e(category_label(f.category))}"]
    if isinstance(conf, (int, float)):
        meta.append(f"<b>Confidence</b> {round(conf * 100)}%")
    meta += tags
    desc = tidy_text(f.description)
    evidence = []
    if rd.get("detected_version"):
        fixed = _fmt_version(rd.get("patched_version"))
        target = (f"; fixed in <b>{_e(fixed)}</b>" if fixed else
                  f"; recommended version <b>{_e(rd['recommended_version'])}</b>" if rd.get("recommended_version")
                  else "")
        evidence.append(f"Detected version <b>{_e(rd.get('detected_version'))}</b>{target}")
    usernames = rd.get("usernames")
    if isinstance(usernames, list) and usernames:
        evidence.append("Disclosed usernames: <b>" + _e(", ".join(str(u) for u in usernames[:20] if u)) + "</b>")
    if rd.get("header") and rd.get("value"):
        evidence.append(f"Header <b>{_e(rd['header'])}</b>: {_e(rd['value'])}")
    if rd.get("dmarc_record"):
        evidence.append(f"Record: {_e(rd['dmarc_record'])}")
    ref = getattr(f, "reference", None) or ""
    refs = rd.get("references") if isinstance(rd.get("references"), list) else []
    links = [ref] if ref else []
    links += [r for r in refs if isinstance(r, str)][:2]
    rows = [
        [Paragraph(f"<font color='{hexc}'><b>{_e(index)}</b></font>&nbsp;&nbsp;<b>{_e(f.title)}</b>", st["cellb"])],
        [Paragraph(" &nbsp;·&nbsp; ".join(meta), st["small"])],
        [Paragraph(f"<b>Issue.</b> {_e(desc)}", st["cell"])],
    ]
    if evidence:
        rows.append([Paragraph("<b>Evidence.</b> " + "<br/>".join(evidence), st["cell"])])
    rows.append([Paragraph(f"<font color='#4338ca'><b>Mitigation.</b></font> "
                           f"{_e(tidy_text(f.remediation) or "Follow the platform vendor's hardening guidance for this issue.")}", st["cell"])])
    if links:
        rows.append([Paragraph("<b>References.</b> " + "<br/>".join(_e(u) for u in links), st["muted"])])
    t = Table(rows, colWidths=[CONTENT_W])
    t.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, LINE),
        ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(hexc)),
        ("BACKGROUND", (0, 0), (-1, 0), PANEL),
        ("BACKGROUND", (0, -1 if not links else -2), (-1, -1 if not links else -2), colors.HexColor("#eef2ff")),
        ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return KeepTogether([t, Spacer(1, 7)])


def _by_priority(story, st, ctx):
    _section(story, st, 3, "Findings by priority",
             "Every issue to fix, grouped by how soon it should be handled. Each one lists its category, the "
             "evidence collected and the recommended mitigation.")
    groups = ctx["priorities"]
    if not groups:
        state = ctx["summary"]["coverage"]["state"]
        story.append(Paragraph("No findings could be assessed: the target did not answer." if state == "unreachable"
                               else "Nothing to fix: no critical, high, medium or low findings.", st["body"]))
        return
    descriptions = {
        "urgent": "Critical issues or vulnerabilities actively exploited in the wild (CISA KEV).",
        "high": "High-severity weaknesses that an attacker can use directly.",
        "software": "Outdated or vulnerable software: WordPress core, themes and plugins, or the site's platform.",
        "hardening": "Defence-in-depth: security headers, email authentication, information disclosure.",
    }
    for g in groups:
        hexc = PRIORITY_HEX[g["key"]]
        head = Table([[Paragraph(f"<font color='white'><b>{g['code']}</b></font>", st["cellb"]),
                       Paragraph(f"<b>{_e(g['title'])}</b> &nbsp;<font color='#64748b'>{_e(g['window'])} · "
                                 f"{len(g['findings'])} finding(s)</font><br/>"
                                 f"<font size='7.5' color='#475569'>{_e(descriptions[g['key']])}</font>", st["cell"])]],
                     colWidths=[1.1 * cm, CONTENT_W - 1.1 * cm])
        head.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), colors.HexColor(hexc)),
                                  ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("ALIGN", (0, 0), (0, 0), "CENTER"),
                                  ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        story.append(CondPageBreak(4 * cm))
        story.append(Spacer(1, 4))
        story.append(head)
        story.append(Spacer(1, 6))
        for i, f in enumerate(g["findings"], 1):
            story.append(_finding_block(f, st, f"{g['code']}.{i}"))


def _by_category(story, st, ctx):
    _section(story, st, 4, "Findings by category",
             "Where the risk comes from: share of the risk score, issues to fix and observations per category.")
    rows = [[Paragraph(h, st["cellh"]) for h in ("Category", "To fix", "Observations", "Highest severity",
                                                   "Share of risk")]]
    for r in ctx["categories"]:
        bar_w = 3.2 * cm
        filled = max(0.05, bar_w * r["share"] / 100.0) if r["share"] else 0.0
        if filled:
            bar = Table([["", ""]], colWidths=[filled, max(0.01, bar_w - filled)], rowHeights=[0.22 * cm])
            bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), colors.HexColor(SEV_HEX.get(r["max_severity"],
                                                                                                "#64748b"))),
                                     ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#eef2f7")),
                                     ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
            share = Table([[bar, Paragraph(f"{r['share']}%", st["small"])]], colWidths=[bar_w + 0.1 * cm, 1.1 * cm])
            share.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                       ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        else:
            share = Paragraph("<font color='#94a3b8'>—</font>", st["small"])
        rows.append([Paragraph(f"<b>{_e(r['label'])}</b>", st["cell"]), Paragraph(str(r["to_fix"]), st["cell"]),
                     Paragraph(str(r["observations"]), st["cell"]),
                     Paragraph(_chip(r["max_severity"].upper(), SEV_HEX.get(r["max_severity"], "#64748b")),
                               st["cell"]), share])
    story.append(_table(rows, [4.6 * cm, 1.7 * cm, 2.3 * cm, 3.3 * cm, CONTENT_W - 11.9 * cm],
                        extra=[("VALIGN", (0, 1), (-1, -1), "MIDDLE")]))


INVENTORY_VULNS_SHOWN = 12


def _fix_for(fixed_in, version=None) -> str:
    """The fix that applies to ``version``: WordPress lists one backport per
    branch ("4.7.40, 4.8.35, … 7.1.5"), far too long for a table cell."""
    from core.wordpress_version import branch_key, is_version_less_than

    parts = [p.strip() for p in str(fixed_in).replace(";", ",").split(",") if p.strip()]
    if len(parts) <= 2:
        return ", ".join(parts)
    key = branch_key(version) if version else None
    same_branch = [p for p in parts if key and branch_key(p) == key]
    if same_branch:
        return same_branch[0]
    newer = [p for p in parts if version and is_version_less_than(version, p)]
    if newer:
        return newer[0]
    return f"{parts[0]} … {parts[-1]}"
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _inventory(story, st, scan, ctx):
    inv = ctx["inventory"]
    wp = inv["wordpress"]
    _section(story, st, 5, INVENTORY_SECTION,
             "Components identified from the site's public pages, with the source of each version and the known "
             "vulnerabilities matched against it.")

    def vuln_text(vulns, version=None):
        if not vulns:
            return "<font color='#16a34a'>none known</font>"
        # A table cell cannot break across pages: an old core with dozens of
        # advisories made the row taller than a page (ReportLab LayoutError).
        shown = sorted(vulns, key=lambda v: (not v.get("kev"), _SEV_ORDER.get(v.get("severity"), 9)))
        shown = shown[:INVENTORY_VULNS_SHOWN]
        lines = [
            f"<font color='{SEV_HEX.get(v['severity'], '#64748b')}'><b>{_e(v['id'])}</b></font>"
            + (" <font color='#dc2626'>KEV</font>" if v["kev"] else "")
            + (f" — fixed in {_e(_fix_for(v['fixed_in'], version))}" if v["fixed_in"] else "") for v in shown]
        hidden = len(vulns) - len(shown)
        if hidden > 0:
            lines.append(f"<font color='#64748b'>… and {hidden} more (listed in the findings)</font>")
        return "<br/>".join(lines)

    status_hex = {"outdated": "#dc2626", "version exposed": "#d97706", "version hidden": "#16a34a"}
    tech_rows = technology_rows(inv)
    if tech_rows:
        rows = [[Paragraph(h, st["cellh"]) for h in ("Platform / technology", "Version", "Detected from", "Status",
                                                       "Known vulnerabilities")]]
        for r in tech_rows:
            rows.append([Paragraph(f"<b>{_e(r['name'])}</b><br/><font size='7'>{_e(r['kind'])}</font>", st["cell"]),
                         Paragraph(_e(r["version"]), st["cell"]),
                         Paragraph(_e(r["source"]), st["cell"]),
                         Paragraph(_chip(r["status"], "#dc2626") if r["eol"] else _e(r["status"]), st["cell"]),
                         Paragraph(vuln_text(r["vulns"], r["version"]) if r["vulns"] else "-", st["cell"])])
        story.append(_table(rows, [3.4 * cm, 2.2 * cm, 3.2 * cm, 3.0 * cm, CONTENT_W - 11.8 * cm]))
        story.append(Spacer(1, 8))
    show_wp = wp["detected"] or not tech_rows
    rows = [[Paragraph(h, st["cellh"]) for h in ("WordPress core", "Version", "Detected from", "Status",
                                                   "Known vulnerabilities")]]
    rows.append([Paragraph("<b>WordPress</b>" + (f"<br/><font size='7'>at {_e(wp['path'])}</font>"
                                                  if wp.get("path") else ""), st["cell"]),
                 Paragraph(_e(wp["version"] or ("hidden" if wp["detected"] else "-")), st["cell"]),
                 Paragraph(_e((wp["source"] or "-").replace("_", " ")), st["cell"]),
                 Paragraph(_chip(wp["status"], status_hex.get(wp["status"], "#64748b"))
                           + (f"<br/><font size='7'>latest branch {_e(wp['latest'])}</font>" if wp.get("latest")
                              else ""), st["cell"]),
                 Paragraph(vuln_text(wp["vulns"], wp["version"]) if wp["detected"] else "-", st["cell"])])
    if show_wp:
        story.append(_table(rows, [3.4 * cm, 2.2 * cm, 3.2 * cm, 3.0 * cm, CONTENT_W - 11.8 * cm]))
        story.append(Spacer(1, 8))

    def component_table(title, items):
        rows = [[Paragraph(h, st["cellh"]) for h in (title, "Version", "Confidence", "Detected from",
                                                       "Known vulnerabilities")]]
        for it in items:
            rows.append([Paragraph(f"<b>{_e(it['slug'])}</b>", st["cell"]),
                         Paragraph(_e(it["version"] or "not published"), st["cell"]),
                         Paragraph(_e(it["confidence"] or "-"), st["cell"]),
                         Paragraph(_e(it["source"] or "-"), st["cell"]),
                         Paragraph(vuln_text(it["vulns"], it["version"]), st["cell"])])
        return _table(rows, [4.2 * cm, 2.2 * cm, 2.0 * cm, 3.8 * cm, CONTENT_W - 12.2 * cm])

    if not show_wp:
        story.append(Paragraph("WordPress themes and plugins do not apply: the site runs another platform.",
                               st["muted"]))
        _hosting(story, st, inv, ctx)
        return
    story.append(component_table("Theme", inv["themes"]) if inv["themes"]
                 else Paragraph("No theme identified from the public pages.", st["muted"]))
    story.append(Spacer(1, 8))
    story.append(component_table("Plugin", inv["plugins"]) if inv["plugins"]
                 else Paragraph("No plugin identified from the public pages.", st["muted"]))
    story.append(Paragraph("A plugin is listed when the site's pages load its files or name it in a generator tag; "
                           "plugins that add nothing to public pages cannot be seen without an authorized active "
                           "scan. 'not published' means the site does not reveal the version, which is good practice.",
                           st["muted"]))

    _hosting(story, st, inv, ctx)


def _hosting(story, st, inv, ctx):
    story.append(Paragraph("Hosting and configuration", st["h2"]))
    summary = ctx["summary"]
    tls = summary.get("tls") or {}
    env = [("Web server", inv.get("server") or "not disclosed"),
           ("Web application firewall", inv.get("waf") or "not checked"),
           ("TLS", (f"{tls.get('protocol')} · {tls.get('cipher') or ''} · certificate by "
                    f"{tls.get('issuer') or '-'} until {tls.get('not_after') or '-'}") if tls else "not checked"),
           ("SPF", inv["email"].get("spf") or "missing"),
           ("DMARC policy", inv["email"].get("dmarc") or "missing")]
    dom = summary.get("domain")
    if dom:
        env.append(("Domain registration", f"{dom.get('registrar') or '-'}"
                                           + (f", expires {dom['expires']} ({dom['days_left']} day{'' if dom['days_left'] == 1 else 's'})"
                                              if dom.get("expires") else "")))
    rows = [[Paragraph(f"<b>{_e(k)}</b>", st["cell"]), Paragraph(_e(v), st["cell"])] for k, v in env]
    story.append(_table(rows, [4.6 * cm, CONTENT_W - 4.6 * cm], header=False))


def _observations(story, st, ctx):
    from core.presentation import category_label

    obs = ctx["summary"]["observations"]
    if not obs:
        return
    _section(story, st, 6, "Observations",
             "Detected technologies, passed checks and scan notes. They do not count towards the risk score and "
             "need no action.")
    rows = [[Paragraph(h, st["cellh"]) for h in ("Observation", "Detail", "Category")]]
    for f in obs:
        desc = str(f.description or "")
        rows.append([Paragraph(f"<b>{_e(f.title)}</b>", st["cell"]),
                     Paragraph(_e(desc[:300] + ("..." if len(desc) > 300 else "")), st["cell"]),
                     Paragraph(_e(category_label(f.category)), st["muted"])])
    story.append(_table(rows, [4.6 * cm, CONTENT_W - 7.4 * cm, 2.8 * cm], head_bg=SOFT))


def _methodology(story, st, ctx, number):
    from reports.generator import GRADE_BANDS

    _section(story, st, number, "Methodology and scoring")
    story.append(Paragraph(_e(ctx["mode_note"]), st["body"]))
    story.append(Spacer(1, 4))
    story.append(Paragraph("<b>Checks performed in this mode</b>", st["body"]))
    for item in ctx["mode_checks"]:
        story.append(Paragraph(f"&bull; {_e(item)}", st["body"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<b>Risk score.</b> Each finding to fix adds risk according to its severity, its confidence and its "
        "category; repeated findings of one category count with diminishing weight, and observations count zero. "
        "The total is normalised to 0-100 (lower is better) and mapped to a grade. A scan that cannot reach the "
        "site gets no score (N/A) instead of a misleading good grade.", st["body"]))
    story.append(Spacer(1, 6))
    head = [Paragraph(f"<para alignment='center'><b>{g}</b></para>", st["cellh"]) for g, _, _ in GRADE_BANDS]
    vals = [Paragraph(f"<para alignment='center'>{lo}-{hi}</para>", st["small"]) for _, lo, hi in GRADE_BANDS]
    t = Table([head, vals], colWidths=[CONTENT_W / len(GRADE_BANDS)] * len(GRADE_BANDS))
    t.setStyle(TableStyle([("BACKGROUND", (i, 0), (i, 0), colors.HexColor(_grade_hex(g, True)))
                           for i, (g, _, _) in enumerate(GRADE_BANDS)]
                          + [("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 1), (-1, 1), 0.5, LINE)]))
    story.append(t)
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<b>Priorities.</b> P1 (48 hours): critical issues and vulnerabilities in the CISA Known Exploited "
        "Vulnerabilities catalog. P2 (7 days): high severity. P3 (14 days): outdated or vulnerable software. "
        "P4 (30 days): configuration hardening.", st["body"]))


def _disclaimer(story, st, ctx, number):
    _section(story, st, number, "Disclaimer")
    box = Table([[Paragraph(_e(ctx["disclaimer"]), st["body"])]], colWidths=[CONTENT_W])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PANEL), ("BOX", (0, 0), (-1, -1), 0.5, LINE),
                             ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                             ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
    story.append(box)


def _contents(story, st, has_obs):
    story.append(Paragraph("Contents", st["h1"]))
    items = ["Executive summary", "Security posture over time", "Findings by priority", "Findings by category",
             INVENTORY_SECTION]
    if has_obs:
        items.append("Observations")
    items += ["Methodology and scoring", "Disclaimer"]
    rows = [[Paragraph(f"<font color='#4f46e5'><b>{i}</b></font>", st["toc"]), Paragraph(_e(t), st["toc"])]
            for i, t in enumerate(items, 1)]
    t = Table(rows, colWidths=[1.0 * cm, CONTENT_W - 1.0 * cm])
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE), ("TOPPADDING", (0, 0), (-1, -1), 2),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    story.append(t)
    story.append(Spacer(1, 18))


# ---------------------------------------------------------------- entry point
def build_pdf(scan, history=None) -> bytes:
    from reports.generator import _build_executive_summary_details, _report_context

    ctx = _report_context(scan, history)
    exec_info = _build_executive_summary_details(scan, ctx["summary"]["counts"])
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=2.3 * cm,
                            bottomMargin=2.2 * cm, title=f"Security report - {scan.target_url}",
                            author="SentinelWP", subject="Website security assessment")

    story = [Spacer(1, 1), PageBreak()]
    has_obs = bool(ctx["summary"]["observations"])
    _contents(story, st, has_obs)
    _executive(story, st, scan, ctx, exec_info)
    _over_time(story, st, scan, ctx)
    _by_priority(story, st, ctx)
    _by_category(story, st, ctx)
    _inventory(story, st, scan, ctx)
    _observations(story, st, ctx)
    n = 7 if has_obs else 6
    _methodology(story, st, ctx, n)
    _disclaimer(story, st, ctx, n + 1)

    canvas_cls = type("ScanReportCanvas", (_ReportCanvas,), {"target": str(scan.target_url)})
    doc.build(story, onFirstPage=lambda c, d: _draw_cover(c, scan, ctx, exec_info), canvasmaker=canvas_cls)
    return buf.getvalue()
