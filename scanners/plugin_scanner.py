"""
WordPress Plugin Enumeration Scanner
- Passive detection: extracts plugin slugs from homepage HTML
- Active probing: checks common plugin directories (safe-active mode only)
- Version detection with confidence rating
"""
import re
from scanners.base import BaseScanner
from core.models import Severity
from scanners.extended_plugins import EXTENDED_PLUGINS


# Additional well-known plugins to merge with extended list
_ACTIVE_PROBE_PLUGINS = list(set(EXTENDED_PLUGINS + [
    "akismet", "jetpack", "wordfence", "yoast-seo", "wordpress-seo",
    "contact-form-7", "woocommerce", "elementor", "classic-editor",
    "all-in-one-seo-pack", "wp-super-cache", "w3-total-cache",
    "really-simple-ssl", "updraftplus", "duplicate-post",
    "wp-mail-smtp", "redirection", "sucuri-scanner",
    "litespeed-cache", "wp-fastest-cache", "autoptimize",
    "google-analytics-for-wordpress", "wp-statistics",
    "better-wp-security", "ithemes-security-pro",
    "all-in-one-wp-migration", "duplicator",
    "wp-file-manager", "revslider", "js_composer",
    "easy-wp-smtp", "loginizer", "limit-login-attempts-reloaded",
]))


# Plugins that announce themselves in a <meta name="generator"> tag.
_GENERATOR_PLUGINS = (
    (re.compile(r"Site Kit by Google\s+v?([0-9][0-9.]*[0-9])", re.I), "google-site-kit"),
    (re.compile(r"Elementor\s+v?([0-9][0-9.]*[0-9])", re.I), "elementor"),
    (re.compile(r"WooCommerce\s+v?([0-9][0-9.]*[0-9])", re.I), "woocommerce"),
    (re.compile(r"Slider Revolution\s+v?([0-9][0-9.]*[0-9])", re.I), "revslider"),
    (re.compile(r"WPML\s+ver:\s*([0-9][0-9.]*[0-9])", re.I), "sitepress-multilingual-cms"),
    (re.compile(r"WP Rocket\s+v?([0-9][0-9.]*[0-9])", re.I), "wp-rocket"),
    (re.compile(r"Employee Directory\s+v?([0-9][0-9.]*[0-9])", re.I), "employee-directory"),
)


def _generator_plugin_versions(html_text: str) -> dict:
    """{slug: version} from <meta name="generator"> tags of known plugins."""
    found = {}
    for content in re.findall(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html_text or "", re.I
    ) + re.findall(
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']', html_text or "", re.I
    ):
        for pattern, slug in _GENERATOR_PLUGINS:
            match = pattern.search(content)
            if match:
                found.setdefault(slug, match.group(1))
    return found


class PluginScanner(BaseScanner):
    # Probes WordPress paths: runs against the install root (subdirectory aware).
    USES_WP_BASE_URL = True
    # Flag to control whether active probing runs (set by orchestrator via scan mode)
    ENABLE_ACTIVE_PROBE = True

    def scan(self) -> list:
        # Always run passive enumeration from HTML
        passive_slugs = self._passive_enumerate()
        # Only run active probing if enabled
        if self.ENABLE_ACTIVE_PROBE:
            self._active_enumerate(exclude=passive_slugs)
        return self.findings

    def _passive_enumerate(self) -> set:
        """Extract plugin slugs from homepage HTML assets (zero extra requests)."""
        resp = self._get(self.target_url)
        if not resp or resp.status_code != 200:
            return set()

        slugs = set(re.findall(r'/wp-content/plugins/([a-zA-Z0-9_-]+)/', resp.text))
        generator_versions = _generator_plugin_versions(resp.text)
        slugs |= set(generator_versions)

        for slug in slugs:
            version = None
            version_confidence = "low"
            source = "page HTML"

            # ?ver= of the plugin's assets. A value without a dot is a cache
            # buster (timestamp or hash), not a version.
            for ver in re.findall(
                rf'/wp-content/plugins/{re.escape(slug)}/[^"\']*[?&](?:amp;)?ver=([0-9][0-9.]*)',
                resp.text
            ):
                if "." in ver:
                    version = ver
                    source = "HTML asset ?ver= parameter"
                    break

            # The plugin's own generator tag prints its version constant: as reliable as readme.txt.
            if slug in generator_versions:
                version = generator_versions[slug]
                version_confidence = "high"
                source = "meta generator tag"

            # readme.txt is an extra request: safe-active / full only.
            readme_ver = self._get_plugin_version_from_readme(slug) if self.ENABLE_ACTIVE_PROBE else None
            if readme_ver:
                version = readme_ver
                version_confidence = "high"
                source = "readme.txt Stable tag"

            severity = Severity.INFO
            desc = f"Plugin detected (passive): {slug}"
            if version:
                desc += f" (version {version}, confidence: {version_confidence}, source: {source})"

            if slug in ("wp-file-manager", "revslider", "js_composer", "easy-wp-smtp"):
                severity = Severity.MEDIUM
                desc += ". This plugin has a history of critical vulnerabilities."

            self._add_finding(
                category="plugins",
                title=f"Plugin Detected: {slug}",
                description=desc,
                severity=severity,
                confidence=0.9,
                remediation="Ensure the plugin is updated to the latest version. "
                            "Remove unused plugins. Monitor for known CVEs.",
                raw_data={
                    "type": "plugin",
                    "slug": slug,
                    "version": version,
                    "version_confidence": version_confidence,
                    "source": source,
                    "detection_method": "passive",
                }
            )

        return slugs

    def _active_enumerate(self, exclude: set = None):
        """Probe known plugin directories via HEAD requests (safe-active mode).

        SCAN-GAP-001: performs a soft-404 check before accepting any HTTP 200 response
        as plugin confirmation. This prevents false positives on WordPress sites using
        custom 404 templates that return HTTP 200 for all unknown URLs.

        HTTP 403 responses are accepted as plugin-confirmed (directory listing denied).
        """
        exclude = exclude or set()
        found_plugins = []
        _soft404_checked = False
        _is_soft404_site = False

        # 403 baseline: if a random canary plugin path also returns 403, a global
        # deny-all rule is in effect — 403 must not count as plugin presence.
        import uuid as _uuid
        canary = f"sentinel_canary_{_uuid.uuid4().hex[:8]}"
        canary_resp = self._head(f"{self.target_url}/wp-content/plugins/{canary}/")
        global_403_block = canary_resp is not None and canary_resp.status_code == 403

        for plugin in _ACTIVE_PROBE_PLUGINS:
            if plugin in exclude:
                continue
            url = f"{self.target_url}/wp-content/plugins/{plugin}/"
            resp = self._head(url)
            if resp is None:
                continue

            if resp.status_code == 403:
                if global_403_block:
                    # Global /plugins/* deny — require readme corroboration
                    version = self._get_plugin_version_from_readme(plugin)
                    if not version:
                        continue
                else:
                    # Isolated 403 → directory listing denied for real plugin path
                    version = self._get_plugin_version_from_readme(plugin)
            elif resp.status_code == 200:
                # HTTP 200 requires soft-404 verification (SCAN-GAP-001)
                if not _soft404_checked:
                    _is_soft404_site = self.is_soft_404(url)
                    _soft404_checked = True
                if _is_soft404_site:
                    # Site returns 200 for non-existent paths — require readme.txt
                    # corroboration so plugins with an empty index.php are still found
                    # without introducing soft-404 false positives.
                    version = self._get_plugin_version_from_readme(plugin)
                    if not version:
                        continue
                else:
                    version = self._get_plugin_version_from_readme(plugin)
            else:
                continue

            # Emit finding for confirmed plugin
            found_plugins.append({"name": plugin, "version": version})
            severity = Severity.INFO
            desc = f"Plugin detected (active probe): {plugin}"
            if version:
                desc += f" (version {version})"
            if plugin in ("wp-file-manager", "revslider", "js_composer", "easy-wp-smtp"):
                severity = Severity.MEDIUM
                desc += ". This plugin has a history of critical vulnerabilities."

            self._add_finding(
                category="plugins",
                title=f"Plugin Detected: {plugin}",
                description=desc,
                severity=severity,
                confidence=0.85,
                remediation="Ensure the plugin is updated to the latest version. "
                            "Remove unused plugins. Monitor for known CVEs.",
                raw_data={
                    "type": "plugin",
                    "slug": plugin,
                    "version": version,
                    "version_confidence": "high" if version else None,
                    "source": "readme.txt Stable tag" if version else "directory probe",
                    "detection_method": "active",
                }
            )

        if found_plugins:
            self._add_finding(
                category="plugins",
                title=f"Active Plugin Enumeration Summary: {len(found_plugins)} additional plugins found",
                description=f"Enumerated {len(found_plugins)} plugins via directory probing: "
                            + ", ".join(p["name"] for p in found_plugins[:15]),
                severity=Severity.LOW,
                confidence=0.9,
                remediation="Block direct access to plugin directories. "
                            "Use security headers to prevent enumeration.",
                raw_data={"plugins": found_plugins}
            )

    def _get_plugin_version_from_readme(self, plugin: str) -> str:
        """Try to read version from readme.txt (Stable tag).

        DETECT-OPEN-004: Sends Cache-Control: no-cache to bypass CDN/proxy stale
        caches that may serve an outdated readme.txt. This is targeted to this
        specific version-evidence request only — it does not affect other scanner
        requests or enumeration probes.
        """
        url = f"{self.target_url}/wp-content/plugins/{plugin}/readme.txt"
        # Cache-Control: no-cache requests a fresh copy from the origin server,
        # bypassing CDN edge caches that may hold stale plugin readme files.
        resp = self._get(url, headers={"Cache-Control": "no-cache", "Pragma": "no-cache"})
        if not resp or resp.status_code != 200:
            return ""
        # Reject HTML soft-404 error pages served with HTTP 200 for missing readme.txt files.
        ctype = (resp.headers.get("Content-Type") or "").lower()
        body = resp.text or ""
        if "text/html" in ctype or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
            return ""
        # Standard WP readme format: Stable tag: X.Y.Z
        match = re.search(r"Stable tag:\s*([\d.]+)", body, re.IGNORECASE)
        if match:
            return match.group(1)
        # Fallback: Version: X.Y.Z
        match = re.search(r"Version:\s*([\d.]+)", body, re.IGNORECASE)
        if match:
            return match.group(1)
        return ""
