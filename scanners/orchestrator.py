"""
Scan orchestrator - coordinates all scanners, computes risk, persists results.
Supports three scan modes: passive, safe-active, full.
"""
from typing import Optional
from core.models import ScanResult, ScanStatus
from core import repository
from scanners.base import BaseScanner
from scanners.wp_detector import WordPressDetector
from scanners.core_security_scanner import CoreSecurityScanner
from scanners.enumeration_scanner import EnumerationScanner
from scanners.exposure_scanner import ExposureScanner
from scanners.headers_scanner import HeadersScanner
from scanners.tls_scanner import TLSScanner
from scanners.plugin_scanner import PluginScanner
from scanners.theme_scanner import ThemeScanner
from scanners.waf_scanner import WAFScanner
from scanners.robots_scanner import RobotsScanner
from scanners.db_export_scanner import DBExportScanner
from scanners.xmlrpc_scanner import XMLRPCScanner
from scanners.rest_api_scanner import RESTAPIScanner
from scanners.cookie_scanner import CookieSecurityScanner
from scanners.whois_scanner import WhoisScanner
from scanners.security_txt_scanner import SecurityTxtScanner
from scanners.dns_scanner import DNSScanner
from scanners.php_artifact_scanner import PhpArtifactScanner
from scanners.technology_scanner import TechnologyScanner
from scanners.platform_probe_scanner import PlatformProbeScanner




# ---------------------------------------------------------------------------
# Scan Profiles — maps mode name to the scanners that should run
# ---------------------------------------------------------------------------
SCAN_PROFILES = {
    # Passive contract: the homepage (over HTTPS and HTTP), TLS handshakes,
    # the RFC 9116 security.txt locations, DNS/WHOIS lookups via third
    # parties, nothing else. Scanners that can do more expose
    # ENABLE_ACTIVE_PROBE / ENABLE_SUBDIR_PROBE, which only safe-active and
    # full turn on.
    "passive": [
        WordPressDetector,
        TechnologyScanner,  # the homepage already fetched: no extra request
        CoreSecurityScanner,
        HeadersScanner,
        TLSScanner,
        PluginScanner,  # page HTML only: no directory probes, no readme.txt
        ThemeScanner,
        WAFScanner,
        CookieSecurityScanner,
        WhoisScanner,
        SecurityTxtScanner,
        DNSScanner,
    ],
    "safe-active": [
        WordPressDetector,
        TechnologyScanner,
        CoreSecurityScanner,
        EnumerationScanner,
        ExposureScanner,
        PlatformProbeScanner,  # Joomla / Magento only: version and exposures
        HeadersScanner,
        TLSScanner,
        PluginScanner,
        ThemeScanner,
        WAFScanner,
        RobotsScanner,
        DBExportScanner,
        XMLRPCScanner,
        RESTAPIScanner,
        CookieSecurityScanner,
        WhoisScanner,
        SecurityTxtScanner,
        DNSScanner,
        PhpArtifactScanner,
    ],
    # 'full' is kept for backward compatibility (API clients, saved schedules)
    # and runs exactly the safe-active scanners; it is defined below as a copy.
}

# 'full' == 'safe-active' (one list to maintain). There is no brute-force or
# other credential-guessing scanner in SentinelWP.
SCAN_PROFILES["full"] = list(SCAN_PROFILES["safe-active"])

# Legacy compatibility alias
ALL_SCANNERS = SCAN_PROFILES["full"]

VALID_MODES = tuple(SCAN_PROFILES.keys())


class ScanOrchestrator:
    """Class wrapper around run_scan for Celery task workers."""
    def __init__(
        self,
        target_url: str,
        scan_mode: str = "passive",
        tenant_id: str = "default-tenant",
        asset_id: Optional[str] = None,
        scan_id: Optional[str] = None,
    ):
        self.target_url = target_url
        self.scan_mode = scan_mode
        self.tenant_id = tenant_id
        self.asset_id = asset_id
        self.scan_id = scan_id

    def run(self, on_step=None) -> ScanResult:
        """Run scanners and finalize; persistence is left to the caller."""
        return run_scan(
            self.target_url,
            scan_mode=self.scan_mode,
            tenant_id=self.tenant_id,
            asset_id=self.asset_id,
            persist=False,
            scan_id=self.scan_id,
            on_step=on_step,
        )


import logging as _logging
_orch_logger = _logging.getLogger("sentinelwp.orchestrator")


def wordpress_base_url(prior_findings: list, target_url: str) -> str:
    """Return the WordPress install root found by WordPressDetector.

    When WordPress lives in a subdirectory (e.g. https://example.com/blog),
    the detector records it as raw_data["base_url"]. Only a base URL that
    sits under target_url is accepted, so a finding can never point
    later scanners at another host.
    """
    root = target_url.rstrip("/")
    for prior in prior_findings or []:
        raw = getattr(prior, "raw_data", None) or {}
        if not raw.get("is_wordpress"):
            continue
        base = str(raw.get("base_url") or "").rstrip("/")
        if base and base != root and base.startswith(root + "/"):
            return base
    return root


def normalize_scan_mode(scan_mode: Optional[str]) -> str:
    """Canonical mode name. Authorizations spell the profile "safe_active": accept
    that spelling instead of silently downgrading the scan to passive."""
    return (scan_mode or "passive").strip().lower().replace("_", "-")


def prepare_scanner(scanner_cls, target_url: str, scan_mode: str, prior_findings: list, context=None):
    """Build a scanner for one step of a scan (shared by every scan runner).

    - active/subdirectory probes only for safe-active and full;
    - scanners that probe WordPress paths (USES_WP_BASE_URL) start from the
      install root the detector found, not the bare target;
    - CoreSecurityScanner reuses the version the detector resolved.
    """
    url = target_url
    if getattr(scanner_cls, "USES_WP_BASE_URL", False):
        url = wordpress_base_url(prior_findings, target_url)
    scanner = scanner_cls(url)
    if context is not None and hasattr(scanner, "context"):
        scanner.context = context
        if url != target_url:
            context.add_shareable(url)
    # Set both ways: a scanner whose class default is "active" (PluginScanner)
    # must not probe in a passive scan.
    active = scan_mode in ("safe-active", "full")
    if hasattr(scanner, "ENABLE_ACTIVE_PROBE"):
        scanner.ENABLE_ACTIVE_PROBE = active
    if hasattr(scanner, "ENABLE_SUBDIR_PROBE"):
        scanner.ENABLE_SUBDIR_PROBE = active
    if getattr(scanner_cls, "__name__", "") == "CoreSecurityScanner":
        for prior in prior_findings or []:
            raw = prior.raw_data or {}
            ver = raw.get("version")
            if ver and raw.get("is_wordpress"):
                scanner.wp_version = str(ver).strip()
                break
    return scanner


def run_scan(
    target_url: str,
    initiated_by: str = "",
    scan_mode: str = "passive",
    scanner_classes: Optional[list] = None,
    persist: bool = True,
    tenant_id: str = "default-tenant",
    asset_id: Optional[str] = None,
    scan_id: Optional[str] = None,
    on_step=None,
) -> ScanResult:
    """
    Execute a scan against target_url using the selected scan mode.
    Returns ScanResult with all findings, score, and grade.

    scan_mode: 'passive' | 'safe-active' | 'full' (default: 'passive')

    NOTE (FUNC-001): 'full' is an alias for 'safe-active'. Destructive probing
    (brute-force) is permanently excluded from all automated profiles.
    """
    if not target_url.startswith("http"):
        target_url = "https://" + target_url
    scan_mode = normalize_scan_mode(scan_mode)

    # FUNC-001: Warn callers that 'full' is treated identically to 'safe-active'.
    if scan_mode == "full":
        _orch_logger.warning(
            "Scan mode 'full' is deprecated and treated as 'safe-active'. "
            "BruteForceScanner is excluded from all automated profiles. "
            "No additional probing beyond safe-active will be performed."
        )

    # Validate target (SSRF protection)
    is_valid, error_msg = BaseScanner.validate_target(target_url)
    if not is_valid:
        raise ValueError(f"Target blocked: {error_msg}")

    if scan_mode not in VALID_MODES:
        _orch_logger.warning("Unknown scan mode %r: running a passive scan.", scan_mode)
        scan_mode = "passive"

    # Link to asset if not explicitly passed
    if not asset_id and persist:
        try:
            asset = repository.ensure_asset_for_target(tenant_id, target_url)
            asset_id = asset.id
        except Exception:
            asset_id = None

    scan_kwargs = {"id": scan_id} if scan_id else {}
    scan = ScanResult(
        **scan_kwargs,
        target_url=target_url,
        status=ScanStatus.RUNNING,
        scan_mode=scan_mode,
        initiated_by=initiated_by,
        tenant_id=tenant_id or "default-tenant",
        asset_id=asset_id,
    )

    if persist:
        repository.save_scan(scan)

    from core.scan_engine import complete_scan, persist_completed_scan, run_scanners

    all_findings = run_scanners(
        scan.id,
        target_url,
        scan_mode,
        scanner_classes=scanner_classes,
        on_step=on_step,
    )
    complete_scan(scan, all_findings)

    if persist:
        persist_completed_scan(scan)

    return scan
