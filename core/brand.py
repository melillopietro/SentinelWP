"""SentinelWP brand mark: a shield holding a watchful eye (the sentinel).

One geometry for every surface: the app (Jinja global ``brand_logo``), the
favicon, the HTML report (inline SVG) and the PDF report (drawn with
ReportLab paths in reports/generator.py from the same coordinates).
"""
from markupsafe import Markup

BRAND_FROM = "#818cf8"   # indigo
BRAND_TO = "#22d3ee"     # cyan
BRAND_INK = "#0b1020"    # shield interior / pupil
BRAND_NAVY = "#0f172a"

# 48 x 48 viewBox
SHIELD = "M24 3 L41 9 V22.5 C41 33 33.8 41.6 24 45 C14.2 41.6 7 33 7 22.5 V9 Z"
SHIELD_INNER = "M24 7.6 L37 12.2 V22.6 C37 30.8 31.5 37.5 24 40.3 C16.5 37.5 11 30.8 11 22.6 V12.2 Z"
EYE = "M12.8 24 C16.4 18.4 20 16.2 24 16.2 C28 16.2 31.6 18.4 35.2 24 C31.6 29.6 28 31.8 24 31.8 C20 31.8 16.4 29.6 12.8 24 Z"


def logo_svg(size: int = 40, uid: str = "swp", title: str = "SentinelWP") -> str:
    """The mark as an SVG string (presentation attributes only: CSP-safe)."""
    g = f"{uid}-grad"
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 48 48" fill="none" '
        f'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{title} logo">'
        f'<defs><linearGradient id="{g}" x1="8" y1="3" x2="40" y2="45" gradientUnits="userSpaceOnUse">'
        f'<stop offset="0" stop-color="{BRAND_FROM}"/><stop offset="1" stop-color="{BRAND_TO}"/>'
        f'</linearGradient></defs>'
        f'<path d="{SHIELD}" fill="url(#{g})"/>'
        f'<path d="{SHIELD_INNER}" fill="{BRAND_INK}"/>'
        f'<path d="{EYE}" stroke="url(#{g})" stroke-width="2.2" stroke-linejoin="round"/>'
        f'<circle cx="24" cy="24" r="4.8" fill="url(#{g})"/>'
        f'<circle cx="24" cy="24" r="2" fill="{BRAND_INK}"/>'
        f'<circle cx="25.7" cy="22.3" r="0.95" fill="#ffffff"/>'
        f'</svg>'
    )


def brand_logo(size: int = 40, uid: str = "swp") -> Markup:
    """Jinja helper: {{ brand_logo(34, 'side') }}."""
    return Markup(logo_svg(size, uid))


FAVICON_SVG = logo_svg(64, "fav").replace(
    'role="img" aria-label="SentinelWP logo"', ""
).encode()
