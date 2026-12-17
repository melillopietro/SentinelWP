"""Technology fingerprinting: what the site runs on, WordPress or not.

Reads the homepage the other scanners already fetched (shared through the
scan context), so it adds no request to the target. Reports:

- one INFO finding listing every technology identified (platform such as
  Joomla or Magento, language, web server, CDN), with the evidence; its
  raw_data carries the list, stored on the scan as `technologies`;
- one finding per detected branch that is past its end of life (Joomla 3,
  Magento 1, Drupal 7...): MEDIUM, HIGH once unsupported for three years.
  PHP is left to HeadersScanner, which already reports it.

WordPress itself is reported by WordPressDetector; it is listed here too so
the technology list is complete, but gets no separate finding.
"""
from __future__ import annotations

from core.models import Severity
from scanners.base import BaseScanner
from scanners.technology_fingerprint import (
    LONG_UNSUPPORTED_DAYS, Page, end_of_life, identify, label, platform,
)

TECHNOLOGY_TITLE_PREFIX = "Technologies Identified"

# End of life already reported by another scanner: HeadersScanner flags PHP
# below 8.2 from X-Powered-By ("Outdated/EOL PHP Version Detected"). A second
# finding would count the same problem twice in the score.
EOL_REPORTED_ELSEWHERE = {"PHP"}


def eol_severity(days: int) -> Severity:
    """MEDIUM once unsupported, HIGH after three years without security fixes."""
    return Severity.HIGH if days > LONG_UNSUPPORTED_DAYS else Severity.MEDIUM


def _cookie_names(resp) -> list:
    names = [getattr(c, "name", "") for c in (getattr(resp, "cookies", None) or [])]
    names = [n for n in names if n]
    raw = getattr(resp, "headers", {}) or {}
    getter = getattr(raw, "get", None)
    header = getter("Set-Cookie") if getter else None
    if header:
        for part in str(header).split(","):
            name = part.split("=", 1)[0].strip()
            if name and " " not in name and name not in names:
                names.append(name)
    return names


class TechnologyScanner(BaseScanner):

    def scan(self) -> list:
        resp = self._get(self.target_url)
        if resp is None:
            return self.findings
        status = getattr(resp, "status_code", 0) or 0
        if status >= 400:
            # An error or challenge page fingerprints the firewall, not the site.
            return self.findings
        page = Page.build(dict(getattr(resp, "headers", {}) or {}), _cookie_names(resp),
                          (getattr(resp, "text", "") or "")[:2_000_000])
        techs = identify(page)
        if not techs:
            return self.findings
        self._report_stack(techs, page_html=page.html if hasattr(page, "html") else (getattr(resp, "text", "") or ""))
        for tech in techs:
            self._report_end_of_life(tech)
        return self.findings

    def _report_stack(self, techs: list, page_html: str = "") -> None:
        from scanners.platform_probe_scanner import extensions_on_homepage

        main = platform(techs)
        names = ", ".join(label(t) for t in techs)
        lines = [f"- {t['category_label']}: {label(t)} ({'; '.join(t['evidence'][:2])})" for t in techs]
        # Joomla extensions / Magento modules named by the page: the passive
        # counterpart of the WordPress plugin list (versions: safe-active).
        extensions = extensions_on_homepage(main["name"], page_html[:2_000_000]) if main else []
        if extensions:
            lines.append(f"- {main['name']} extensions: " + ", ".join(e["name"] for e in extensions[:20])
                         + (f" (+{len(extensions) - 20} more)" if len(extensions) > 20 else ""))
        self._add_finding(
            category="information_disclosure",
            title=f"{TECHNOLOGY_TITLE_PREFIX}: {names}",
            description=(
                ("Platform: " + label(main) + ". " if main else "")
                + "Identified from the homepage's headers, cookies and HTML:\n" + "\n".join(lines)
            ),
            severity=Severity.INFO,
            confidence=max(t["confidence"] for t in techs),
            remediation=(
                "Keep every component on a supported, patched release. Hiding version numbers "
                "(Server, X-Powered-By, generator tags) makes targeted attacks slightly harder."
            ),
            raw_data={
                "technologies": techs,
                "platform": main["name"] if main else None,
                "platform_version": main.get("version") if main else None,
                "extensions": extensions,
            },
        )

    def _report_end_of_life(self, tech: dict) -> None:
        if tech["name"] in EOL_REPORTED_ELSEWHERE:
            return
        eol = end_of_life(tech)
        if not eol:
            return
        years = eol["days"] / 365.25
        severity = eol_severity(eol["days"])
        since = eol["eol"].strftime("%B %Y")
        self._add_finding(
            category="configuration",
            title=f"End-of-Life Software: {label(tech)}",
            description=(
                f"The site runs {label(tech)}. {eol['branch']} stopped receiving security fixes in {since} "
                f"({years:.1f} years ago): vulnerabilities found since then are not patched. "
                f"Detected from: {'; '.join(tech['evidence'][:2])}."
            ),
            severity=severity,
            confidence=tech["confidence"],
            remediation=(
                f"Upgrade {tech['name']} to a supported release. Until then, put the site behind a WAF "
                f"and restrict its administrative areas."
            ),
            raw_data={
                "vulnerability_id": f"eol-{tech['name'].lower().replace(' ', '-')}",
                "software": tech["name"],
                "detected_version": tech.get("version"),
                "eol_branch": eol["branch"],
                "eol_date": eol["eol"].isoformat(),
                "evidence": tech["evidence"],
            },
        )
