"""
Shared scan post-processing: CVE enrichment, local intel matching, metadata extraction.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from config import OSV_LIVE_ENRICHMENT_ENABLED
from core.models import Finding, ScanResult, ScanStatus, Severity
from core.risk_engine import compute_risk_score
from core.wordpress_version import (
    collect_detected_plugins,
    collect_detected_themes,
    normalize_wp_version_label,
    is_untracked_legacy_branch,
    is_version_less_than,
    latest_wordpress_release,
    recommended_security_release,
)

logger = logging.getLogger(__name__)


def _versions_text(value) -> str:
    """'["7.1.2"]', ['7.1.2', '6.8.3'] or '7.1.2' as plain text."""
    if value in (None, "", "N/A"):
        return ""
    if isinstance(value, str) and value.strip().startswith("["):
        try:
            value = json.loads(value)
        except ValueError:
            value = [v.strip(" '\"") for v in value.strip("[]").split(",")]
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v not in (None, ""))
    return str(value)


def _severity_from_cvss(cvss: float, match_status: str) -> Severity:
    if match_status == "version_unknown":
        return Severity.MEDIUM
    if cvss >= 9.0:
        return Severity.CRITICAL
    if cvss >= 7.0:
        return Severity.HIGH
    if cvss >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def apply_vulnerability_intelligence(all_findings: List[Finding], scan_id: str, wp_version: Optional[str],
                                     platforms: Optional[List[dict]] = None) -> List[Finding]:
    if OSV_LIVE_ENRICHMENT_ENABLED:
        try:
            from scanners.vuln_intel import enrich_findings_with_cves
            all_findings = enrich_findings_with_cves(all_findings)
        except Exception as exc:
            logger.debug("OSV enrichment skipped: %s", exc)

    # CVEs already reported as vulnerabilities (by OSV enrichment). Only real
    # vulnerability findings count: other findings may mention a CVE in
    # raw_data (e.g. a theme precondition) without reporting it, and must not
    # suppress the CVE finding itself.
    existing_cves = set()
    for f in all_findings:
        raw = f.raw_data or {}
        if raw.get("cve") and (f.category == "vulnerability_intelligence" or raw.get("reports_cve")):
            existing_cves.add(raw["cve"])
        for m in raw.get("cve_matches") or []:
            cve_id = m.get("cve_id")
            if cve_id:
                existing_cves.add(cve_id)

    detected_plugins = (collect_detected_plugins(all_findings) + collect_detected_themes(all_findings)
                        + _extensions_for_intel(all_findings))

    try:
        from core.vulnerability_intelligence.service import match_scan_findings

        vuln_matches = match_scan_findings(wp_version, detected_plugins, platforms=platforms or [])
        # Consolidate version_unknown floods into one advisory per component (FP vector 11)
        unknown_by_slug: dict = {}
        confirmed_matches = []
        for vm in vuln_matches:
            cve = vm.get("cve")
            if cve and cve in existing_cves:
                continue
            match_status = vm.get("match_status", "affected")
            slug = vm.get("plugin_slug") or vm.get("slug") or "unknown"
            if vm.get("software_type") == "core":
                slug = vm.get("slug") or "wordpress"
            if match_status in ("version_unknown", "range_unknown"):
                unknown_by_slug.setdefault(slug, []).append(vm)
            else:
                confirmed_matches.append(vm)

        for slug, cve_list in unknown_by_slug.items():
            kev_any = any(m.get("kev_listed") for m in cve_list)
            sample_cves = [m.get("cve") for m in cve_list if m.get("cve")][:8]
            title = f"Potential Exposure: Component Version Unverified — {slug} ({len(cve_list)} Potential CVEs)"
            if kev_any:
                title += " [Includes CISA KEV]"
            desc = (
                f"Component '{slug}' could not be matched reliably (version or affected range unknown). "
                f"{len(cve_list)} historical CVE record(s) exist for this component"
                + (f" (examples: {', '.join(sample_cves)})" if sample_cves else "")
                + ". These are informational until the installed version is confirmed."
            )
            all_findings.append(
                Finding(
                    scan_id=scan_id,
                    category="vulnerability_intelligence",
                    title=title,
                    description=desc,
                    severity=Severity.LOW,
                    confidence=0.4,
                    remediation=f"Identify the installed version of '{slug}' and re-scan, or update to the latest release.",
                    reference="",
                    raw_data={
                        "match_status": "version_unknown",
                        # Stable identity: the title carries a count that changes between scans.
                        "vulnerability_id": f"unverified-component:{slug}",
                        "location": f"component:{slug}",
                        "slug": slug,
                        "potential_cve_count": len(cve_list),
                        "sample_cves": sample_cves,
                        "kev_listed": kev_any,
                    },
                )
            )

        for vm in confirmed_matches:
            cve = vm.get("cve")
            cvss = float(vm.get("cvss_score") or 0)
            match_status = vm.get("match_status", "affected")
            sev = _severity_from_cvss(cvss, match_status)
            informational = bool(vm.get("informational"))
            if informational:
                sev = Severity.INFO

            slug = vm.get("plugin_slug") or vm.get("slug") or "unknown"
            software_type = vm.get("software_type") or "plugin"
            if software_type == "core":
                slug = vm.get("slug") or "wordpress"

            # A version guessed from e.g. a ?ver= asset query string may be the
            # WordPress core version or a cache-buster: report the match, but
            # do not present it as confirmed.
            low_confidence_version = (
                software_type != "core"
                and str(vm.get("version_confidence") or "").lower() != "high"
            )

            if informational:
                label = cve or str(vm.get("title") or "").strip() or "Unnamed advisory"
                title = f"Advisory (informational): {label} — {slug} {vm.get('detected_version', '')}"
            elif cve:
                title = f"Vulnerability: {cve} — {slug} {vm.get('detected_version', '')}"
            else:
                # No CVE id: name the advisory by its Wordfence title, not "Unknown CVE".
                advisory = str(vm.get("title") or "").strip() or "Unnamed advisory"
                title = f"Vulnerability: {advisory} — {slug} {vm.get('detected_version', '')}"
            fixed_in = _versions_text(vm.get("patched_version"))
            affected = vm.get("affected_range")
            range_text = f" (affected: {affected})" if isinstance(affected, str) and affected and "{" not in affected else ""
            desc = (
                (f"{str(vm.get('title')).strip()}. " if cve and vm.get("title") else "")
                + f"{cve or 'This vulnerability'} affects {slug} version {vm.get('detected_version', 'unknown')}"
                f"{range_text}. "
                + (f"Fixed in {fixed_in}." if fixed_in else "No fixed version is listed yet.")
            )
            if low_confidence_version:
                desc += (
                    " The installed version was inferred with low confidence; "
                    "confirm it before treating this as exploitable."
                )
            if informational:
                desc += (
                    " Wordfence classifies this advisory as informational: a known design "
                    "trait rather than an exploitable flaw of this version."
                )

            if vm.get("kev_listed"):
                title += " [Listed in CISA KEV]"

            refs = vm.get("references") or []
            reference = refs[0] if isinstance(refs, list) and refs else ""

            vuln_ref = cve or vm.get("vuln_record_id") or "unknown"
            raw = dict(vm)
            # Stable identity across scans: titles embed the detected version.
            raw["vulnerability_id"] = f"{software_type}:{slug}:{vuln_ref}"
            raw["location"] = f"{software_type}:{slug}"

            confidence = 0.95 if match_status == "affected" else 0.6
            if low_confidence_version:
                confidence = min(confidence, 0.5)

            all_findings.append(
                Finding(
                    scan_id=scan_id,
                    category="vulnerability_intelligence",
                    title=title,
                    description=desc,
                    severity=sev,
                    confidence=confidence,
                    remediation=(f"Update {slug} to version {fixed_in} or later." if fixed_in else
                                 f"No fixed version of {slug} is listed yet: remove or disable it, or "
                                 "mitigate with a WAF rule until a fix is released."),
                    reference=reference,
                    raw_data=raw,
                    cve_id=cve or None,
                )
            )
    except Exception as exc:
        logger.warning("Local vulnerability intelligence matching failed: %s", exc)

    return all_findings


def _add_legacy_branch_finding(all_findings: List[Finding], scan_id: str, wp_version: str) -> List[Finding]:
    latest = latest_wordpress_release()
    all_findings.append(
        Finding(
            scan_id=scan_id,
            category="configuration",
            title=f"WordPress Core Branch Outdated ({wp_version} → {latest})",
            description=(
                f"Detected WordPress {wp_version}, on a branch older than every branch "
                f"SentinelWP tracks for security releases. Old branches may no longer receive "
                f"security fixes; the current release is {latest}."
            ),
            severity=Severity.MEDIUM,
            confidence=0.9,
            remediation=f"Upgrade WordPress to the current release ({latest}).",
            reference="https://wordpress.org/news/category/releases/",
            raw_data={
                "detected_version": wp_version,
                "recommended_version": latest,
                "legacy_branch": True,
                # Same identity as the per-branch update finding: one lifecycle item.
                "vulnerability_id": "wordpress-core-security-update",
                "location": "core:wordpress",
            },
        )
    )
    return all_findings


def add_core_maintenance_findings(all_findings: List[Finding], scan_id: str, wp_version: Optional[str]) -> List[Finding]:
    if not wp_version:
        return all_findings
    latest = recommended_security_release(wp_version)
    if not latest and is_untracked_legacy_branch(wp_version):
        return _add_legacy_branch_finding(all_findings, scan_id, wp_version)
    if not latest or not is_version_less_than(wp_version, latest):
        return all_findings

    all_findings.append(
        Finding(
            scan_id=scan_id,
            category="configuration",
            title=f"WordPress Core Update Available ({wp_version} → {latest})",
            description=(
                f"Detected WordPress {wp_version}. The latest security release for this branch is {latest}. "
                "Apply updates promptly, especially after critical core advisories."
            ),
            severity=Severity.MEDIUM,
            confidence=0.9,
            remediation=f"Upgrade WordPress to {latest} or newer on this branch.",
            reference="https://wordpress.org/news/category/releases/",
            raw_data={
                "detected_version": wp_version,
                "recommended_version": latest,
                # Stable identity: the title embeds both versions.
                "vulnerability_id": "wordpress-core-security-update",
                "location": "core:wordpress",
            },
        )
    )
    return all_findings


_NO_VERSION_LABELS = ("none", "null", "unknown")


def _is_detector_finding(f: Finding) -> bool:
    raw = f.raw_data or {}
    return f.title == "WordPress CMS Detected" or (
        raw.get("is_wordpress") is True and raw.get("wp_confidence") is not None
    )


def resolve_wordpress_metadata(all_findings: List[Finding]) -> dict:
    """WordPress status of a scan, decided once for every runner.

    WordPressDetector is authoritative: its version, source and confidence
    travel together. Other findings only say *whether* the site is WordPress;
    a plugin or theme version is never taken as the core version.
    """
    detector = next((f for f in all_findings if _is_detector_finding(f)), None)
    if detector is not None:
        raw = detector.raw_data or {}
        value = str(raw.get("version") or "").strip()
        version = None
        if value and value.lower() not in _NO_VERSION_LABELS:
            version = normalize_wp_version_label(value)
        if version:
            return {
                "is_wordpress": True,
                "version": version,
                "source": raw.get("version_source"),
                "confidence": raw.get("version_confidence"),
            }
        return {"is_wordpress": True, "version": "Unknown", "source": None, "confidence": None}

    if any((f.raw_data or {}).get("is_wordpress") is True or _is_wp_component_finding(f) for f in all_findings):
        return {"is_wordpress": True, "version": "Unknown", "source": None, "confidence": None}
    if _detector_did_not_finish(all_findings):
        # The detector timed out, was blocked or skipped: the scan cannot say "Not WordPress".
        return {"is_wordpress": False, "version": "Unknown", "source": None, "confidence": None}
    return {"is_wordpress": False, "version": "Not WordPress", "source": None, "confidence": None}


def _is_wp_component_finding(f: Finding) -> bool:
    """A plugin or theme found under wp-content: proof of WordPress (not of its version)."""
    raw = f.raw_data or {}
    if f.category == "plugins" and raw.get("slug"):
        return True
    return str(f.title or "").startswith("Theme Identified:") and bool(raw.get("slug") or raw.get("theme"))


def _detector_did_not_finish(all_findings: List[Finding]) -> bool:
    """True when a partial-scan finding shows WordPressDetector did not complete cleanly."""
    for f in all_findings:
        raw = f.raw_data or {}
        if not raw.get("scan_partial"):
            continue
        completed = raw.get("completed_scanners")
        if completed is not None and "WordPressDetector" not in completed:
            return True
        for key in ("failed_scanners", "blocked_scanners", "skipped_scanners", "interrupted_scanners"):
            if "WordPressDetector" in (raw.get(key) or []):
                return True
    return False


def apply_wordpress_metadata(scan: ScanResult, meta: dict) -> None:
    """Write the same values to the wordpress_* and wp_* field families."""
    scan.is_wordpress = scan.wordpress_detected = bool(meta["is_wordpress"])
    scan.wp_version = scan.wordpress_version = meta["version"]
    scan.wp_version_source = scan.wordpress_version_source = meta["source"]
    scan.wp_version_confidence = scan.wordpress_version_confidence = meta["confidence"]


def _whois_info(all_findings: List[Finding]):
    for f in all_findings:
        info = (f.raw_data or {}).get("whois_info")
        if info:
            return info
    return None


def platform_versions(all_findings: List[Finding]) -> dict:
    """Exact versions of non-WordPress platforms found by PlatformProbeScanner:
    {"Joomla": {"version": "3.10.12", "source": "...", "exact": True}}."""
    out: dict = {}
    for f in all_findings:
        raw = f.raw_data or {}
        name, version = raw.get("platform"), raw.get("platform_version")
        if name and version and raw.get("version_source"):
            out[name] = {"version": version, "source": raw.get("version_source"),
                         "exact": bool(raw.get("exact_version"))}
    return out


def _technologies(all_findings: List[Finding]) -> Optional[str]:
    """JSON list of the technologies TechnologyScanner identified, or None.
    A platform version read by PlatformProbeScanner (manifest, release notes)
    replaces the one inferred from the homepage ("3.x")."""
    import json

    probed = platform_versions(all_findings)
    for f in all_findings:
        techs = (f.raw_data or {}).get("technologies")
        if isinstance(techs, list) and techs:
            techs = [dict(t) for t in techs]
            for t in techs:
                found = probed.get(t.get("name"))
                if found:
                    t["version"] = found["version"]
                    t["evidence"] = [f"version from {found['source']}"] + list(t.get("evidence") or [])[:3]
            return json.dumps(techs)
    return None


def _extensions_for_intel(all_findings: List[Finding]) -> List[dict]:
    """Joomla / Drupal / PrestaShop / Magento extensions as components to match
    against the extension CVEs from NVD (type "extension", see nvd_cpe_client)."""
    from core.vulnerability_intelligence.nvd_cpe_client import extension_lookup_slugs
    from scanners.platform_probe_scanner import platform_extensions

    out = []
    for e in platform_extensions(all_findings):
        lookups = extension_lookup_slugs(e["platform"].lower(), e)
        if lookups:
            out.append({"slug": e["name"], "version": e.get("version"), "type": "extension",
                        "lookup_slugs": lookups, "version_confidence": "high" if e.get("version") else None})
    return out


def _platforms_for_intel(all_findings: List[Finding]) -> List[dict]:
    """[{"slug", "version"}] of platforms whose exact version is known."""
    return [{"slug": name.lower(), "version": info["version"], "version_confidence": "high"}
            for name, info in platform_versions(all_findings).items() if info["exact"]]


def extract_scan_metadata(all_findings: List[Finding]) -> Tuple[bool, Optional[str], Optional[str]]:
    meta = resolve_wordpress_metadata(all_findings)
    return meta["is_wordpress"], meta["version"], _whois_info(all_findings)


def finalize_scan_findings(all_findings: List[Finding], scan: ScanResult) -> List[Finding]:
    meta = resolve_wordpress_metadata(all_findings)
    apply_wordpress_metadata(scan, meta)
    scan.whois_info = _whois_info(all_findings)
    scan.technologies = _technologies(all_findings)

    wp_version = meta["version"]
    wp_for_intel = wp_version if meta["is_wordpress"] and wp_version not in ("Unknown", "Not WordPress") else None
    all_findings = apply_vulnerability_intelligence(all_findings, scan.id, wp_for_intel,
                                                    platforms=_platforms_for_intel(all_findings))
    all_findings = add_core_maintenance_findings(all_findings, scan.id, wp_for_intel)
    return all_findings


def finalize_and_score_scan(all_findings: List[Finding], scan: ScanResult) -> List[Finding]:
    """Single entry point: metadata, intel enrichment, risk score (sync + async)."""
    all_findings = finalize_scan_findings(all_findings, scan)
    score, grade = compute_risk_score(all_findings)
    scan.score = score
    scan.grade = grade
    scan.findings = all_findings
    return all_findings


def mark_scan_completed(scan: ScanResult) -> None:
    scan.status = ScanStatus.COMPLETED
    scan.completed_at = datetime.now(timezone.utc).isoformat()
