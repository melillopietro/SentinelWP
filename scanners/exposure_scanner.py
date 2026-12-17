"""
WordPress Exposure Scanner
- wp-admin / wp-login.php accessibility
- xmlrpc.php exposure
- wp-cron.php exposure
- debug.log exposure
- wp-config.php backup files
- install.php accessible
- readme.html / license.txt exposure
- directory listing (uploads, plugins, themes)
"""
import re
from scanners.base import BaseScanner
from core.models import Severity


# Markup rendered only by the logged-in wp-admin dashboard.
_DASHBOARD_MARKERS = ('id="wpadminbar"', 'id="adminmenu"', "dashboard-widgets", 'id="wpbody-content"')
# The login form (served at /wp-admin/ by some setups instead of a redirect).
_LOGIN_FORM_MARKERS = ('id="loginform"', 'name="log"', "wp-login.php?action=lostpassword")
# Stock core files: text that a themed 404 page would not contain.
_CORE_FILE_MARKERS = {
    "readme.html": ("Semantic Personal Publishing Platform", 'id="logo"'),
    "license.txt": ("WordPress - Web publishing software",),
}
# PHP error_log entries ("[13-Dec-2026 10:00:00 UTC] PHP Warning: ...") or
# WordPress database errors.
_DEBUG_LOG_LINE = re.compile(
    r"^\[\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2}[^\]]*\]\s+(?:PHP |WordPress database error)"
    r"|PHP (?:Fatal error|Warning|Notice|Deprecated|Parse error):"
    r"|WordPress database error ",
    re.MULTILINE,
)


def _looks_like_adminer(body: str) -> bool:
    """Adminer's own login form or page, not a page that merely names it.

    A WordPress 404 or search page served with 200 often repeats the requested
    path ("adminer.php") in its text or canonical link.
    """
    lowered = body.lower()
    if "auth[driver]" in lowered or "auth[username]" in lowered:
        return True
    title = re.search(r"<title[^>]*>([^<]*)</title>", lowered)
    return bool(title and "adminer" in title.group(1) and "adminer.org" in lowered)


class ExposureScanner(BaseScanner):
    # Probes WordPress paths: runs against the install root (subdirectory aware).
    USES_WP_BASE_URL = True
    @staticmethod
    def _is_soft_404(resp) -> bool:
        """Delegate to shared soft-404 heuristics (enterprise FP control)."""
        from scanners.soft404 import response_is_soft_404
        return response_is_soft_404(resp)

    def scan(self) -> list:
        self._check_wp_admin()
        self._check_xmlrpc()
        self._check_git_exposure()
        self._check_env_exposure()
        self._check_adminer_and_tools()
        self._check_debug_log()
        self._check_wp_config_backups()
        self._check_wp_config_sample()
        self._check_install_php()
        self._check_setup_config()
        self._check_upgrade_php()
        self._check_timthumb()
        self._check_readme_license()
        self._check_directory_listing()
        self._check_wp_cron()
        return self.findings

    def _check_wp_admin(self):
        """Check if wp-admin is publicly accessible without restriction"""
        url = f"{self.target_url}/wp-admin/"
        resp = self._get(url, allow_redirects=False)
        if resp is None:
            return
        # If it redirects to wp-login.php, that's expected (not logged in)
        if resp.status_code in (301, 302):
            location = resp.headers.get("Location", "")
            if "wp-login.php" in location:
                self._add_finding(
                    category="exposure",
                    title="wp-admin Publicly Accessible (Login Required)",
                    description="The /wp-admin/ path is publicly reachable and redirects to login. "
                                "Consider restricting access by IP or VPN.",
                    severity=Severity.LOW,
                    confidence=0.7,
                    remediation="Restrict /wp-admin/ access via .htaccess IP whitelist, "
                                "VPN requirement, or a WAF rule. Example: "
                                "<Files wp-login.php> Order Deny,Allow Deny from all Allow from YOUR_IP </Files>",
                )
                return
        if resp.status_code == 200:
            body = (resp.text or "").lower()
            if any(m in body for m in _LOGIN_FORM_MARKERS):
                # Login form served directly at /wp-admin/: authentication is enforced.
                self._add_finding(
                    category="exposure",
                    title="wp-admin Publicly Accessible (Login Required)",
                    description="The /wp-admin/ path is publicly reachable and shows the login form. "
                                "Consider restricting access by IP or VPN.",
                    severity=Severity.LOW,
                    confidence=0.7,
                    remediation="Restrict /wp-admin/ access via an IP allowlist, VPN requirement, or a WAF rule.",
                )
                return
            # A 200 alone proves nothing (catch-all pages, non-WordPress sites):
            # require markup that only the logged-in dashboard renders.
            if not any(m in body for m in _DASHBOARD_MARKERS) or self._is_soft_404(resp):
                return
            self._add_finding(
                category="exposure",
                title="wp-admin Dashboard Publicly Accessible",
                description="The WordPress admin dashboard is accessible without authentication redirect. "
                            "This may indicate misconfiguration or a publicly visible admin panel.",
                severity=Severity.HIGH,
                confidence=0.85,
                remediation="Restrict /wp-admin/ access by IP whitelist, require VPN, or ensure authentication is enforced.",
            )

    def _check_xmlrpc(self):
        """Check if xmlrpc.php is accessible and accepts POST"""
        url = f"{self.target_url}/xmlrpc.php"
        resp = self._get(url)
        if resp is None:
            return
        if resp.status_code == 200 and "XML-RPC server accepts POST requests only" in resp.text:
            self._add_finding(
                category="exposure",
                title="XML-RPC Interface Enabled",
                description="xmlrpc.php is publicly accessible. This is informational — "
                            "whether it poses a risk depends on which methods are enabled "
                            "(checked separately by the XML-RPC method scanner).",
                severity=Severity.INFO,
                confidence=0.95,
                remediation="Disable XML-RPC if not needed: add_filter('xmlrpc_enabled', '__return_false'); "
                            "Or restrict via .htaccess or WAF rules.",
                reference="https://kinsta.com/blog/xmlrpc-php/",
                raw_data={"url": url, "status": resp.status_code}
            )
        elif resp.status_code == 405:
            self._add_finding(
                category="exposure",
                title="XML-RPC Interface Active (405 on GET)",
                description="xmlrpc.php responds with 405 Method Not Allowed on GET, confirming it is active.",
                severity=Severity.INFO,
                confidence=0.8,
                remediation="Disable XML-RPC if not required for external integrations.",
            )

    def _check_git_exposure(self):
        """Check if .git directory is publicly exposed (/.git/HEAD, /.git/config)"""
        head_url = f"{self.target_url}/.git/HEAD"
        resp = self._get(head_url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return

        text = resp.text.strip()
        # Valid git HEAD starts with 'ref: refs/' or is a 40-char commit SHA
        is_git_head = text.startswith("ref: refs/") or bool(re.match(r"^[0-9a-fA-F]{40}$", text))
        if is_git_head:
            self._add_finding(
                category="exposure",
                title="Git Repository Exposed (/.git/HEAD)",
                description="The .git repository is publicly accessible. Attackers can reconstruct "
                            "the full source code, commit history, and sensitive credentials in wp-config.php.",
                severity=Severity.CRITICAL,
                confidence=0.99,
                remediation="Block access to all hidden dot-directories in your web server config. "
                            "Nginx: location ~ /\\.git { deny all; } "
                            "Apache: <DirectoryMatch \"/\\.git\"> Order Deny,Allow Deny from all </DirectoryMatch>",
                reference="https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Review_Webpage_Content_for_Information_Leakage",
                raw_data={"url": head_url, "content_preview": text[:80]}
            )

    def _check_env_exposure(self):
        """Check for exposed environment files (/.env, /.env.local, /.env.production)"""
        env_files = [".env", ".env.local", ".env.production", ".env.backup", ".env.stage"]
        for env_name in env_files:
            url = f"{self.target_url}/{env_name}"
            resp = self._get(url)
            if not resp or resp.status_code != 200 or self._is_soft_404(resp):
                continue

            text = resp.text
            # Anti-false-positive: ensure it is not HTML
            if "<!doctype" in text.lower() or "<html" in text.lower() or "<head" in text.lower():
                continue

            # Look for environment variable patterns: KEY=VALUE
            if re.search(r"^(DB_|APP_|WORDPRESS_|MYSQL_|SECRET_|API_|AWS_|JWT_|ENVIRONMENT=|PORT=)", text, re.MULTILINE):
                self._add_finding(
                    category="exposure",
                    title=f"Environment Configuration File Exposed: /{env_name}",
                    description=f"A dotenv file (/{env_name}) is publicly readable. "
                                f"It typically contains database credentials, application secrets, and API keys.",
                    severity=Severity.CRITICAL,
                    confidence=0.98,
                    remediation=f"Delete or block public access to /{env_name} immediately. "
                                "Rotate all credentials and secret keys defined within the file.",
                    raw_data={"file": env_name, "content_redacted": True}
                )
                break  # One env file finding is sufficient

    def _check_adminer_and_tools(self):
        """Check for standalone database managers and diagnostic scripts left in webroot"""
        # Adminer check
        adminer_url = f"{self.target_url}/adminer.php"
        resp = self._get(adminer_url)
        if resp and resp.status_code == 200 and not self._is_soft_404(resp):
            if _looks_like_adminer(resp.text or ""):
                self._add_finding(
                    category="exposure",
                    title="Database Management Tool Exposed: /adminer.php",
                    description="The standalone database management script Adminer is publicly accessible in the web root. "
                                "Attackers can use this to connect to local or remote databases or exploit known Adminer vulnerabilities.",
                    severity=Severity.HIGH,
                    confidence=0.95,
                    remediation="Remove adminer.php from the web server immediately.",
                    raw_data={"url": adminer_url}
                )

        # phpinfo check
        phpinfo_url = f"{self.target_url}/phpinfo.php"
        resp = self._get(phpinfo_url)
        if resp and resp.status_code == 200 and not self._is_soft_404(resp):
            text_lower = resp.text.lower()
            if "php version" in text_lower and ("php license" in text_lower or "configuration" in text_lower or "server api" in text_lower):
                self._add_finding(
                    category="information_disclosure",
                    title="PHP Diagnostic Script Exposed (phpinfo.php)",
                    description="phpinfo() output is publicly viewable, revealing PHP compilation details, "
                                "system environment variables, extension versions, and server paths.",
                    severity=Severity.HIGH,
                    confidence=0.95,
                    remediation="Remove phpinfo.php from the web server immediately.",
                    raw_data={"url": phpinfo_url}
                )

    def _check_debug_log(self):
        """Check if debug.log is publicly accessible"""
        url = f"{self.target_url}/wp-content/debug.log"
        resp = self._get(url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return

        text = resp.text or ""
        # Anti-false-positive: must not be an HTML page or a JSON catch-all,
        # and must contain actual PHP / WordPress log entries.
        lowered = text.lower()
        if "<!doctype" in lowered or "<html" in lowered:
            return
        if "json" in (resp.headers.get("Content-Type") or "").lower():
            return

        if _DEBUG_LOG_LINE.search(text):
            size_bytes = len(resp.content)
            if getattr(resp, "body_truncated", False):
                try:
                    size_bytes = int(resp.headers.get("Content-Length") or size_bytes)
                except ValueError:
                    pass
            self._add_finding(
                category="exposure",
                title="Debug Log Publicly Accessible",
                description="wp-content/debug.log is readable. It may contain sensitive information "
                            "such as file paths, database errors, plugin errors, and stack traces. "
                            "Content not stored — credentials and secrets redacted.",
                severity=Severity.CRITICAL,
                confidence=0.95,
                remediation="Remove debug.log from the public directory. Set WP_DEBUG_LOG to a non-public path. "
                            "Block access via .htaccess: <Files debug.log> Order Deny,Allow Deny from all </Files>",
                raw_data={
                    "url": url,
                    "size_bytes": size_bytes,
                    "size_is_lower_bound": bool(getattr(resp, "body_truncated", False))
                    and not resp.headers.get("Content-Length"),
                    "content_redacted": True,
                }
            )

    def _check_wp_config_backups(self):
        """Check for common wp-config backup files with anti-false-positive validation"""
        backup_names = [
            "wp-config.php.bak", "wp-config.php.old", "wp-config.php.save",
            "wp-config.php.swp", "wp-config.php~", "wp-config.bak",
            "wp-config.old", "wp-config.txt"
        ]
        for name in backup_names:
            url = f"{self.target_url}/{name}"
            resp = self._get(url)
            if not resp or resp.status_code != 200 or self._is_soft_404(resp):
                continue

            text = resp.text
            # Anti-false-positive: must not be an HTML template
            if "<!doctype html" in text.lower() or "<html" in text.lower():
                continue

            # Must contain wp-config style content
            is_valid_backup = any(token in text for token in ("DB_NAME", "DB_PASSWORD", "DB_USER", "AUTH_KEY", "table_prefix", "<?php"))
            if is_valid_backup:
                self._add_finding(
                    category="exposure",
                    title=f"wp-config Backup File Accessible: {name}",
                    description=f"A backup of wp-config.php ({name}) is publicly downloadable. "
                                f"This file contains database credentials, auth keys, and salts. "
                                f"Content not stored — credentials and secrets must be immediately rotated.",
                    severity=Severity.CRITICAL,
                    confidence=0.95,
                    remediation="Delete all backup copies of wp-config.php from the webroot immediately. "
                                "Block access to .php.* extensions via server configuration. "
                                "Rotate all database passwords, auth keys, and salts.",
                    raw_data={"url": url, "filename": name, "content_redacted": True}
                )
                break  # One finding is enough

    def _check_wp_config_sample(self):
        """Check if wp-config-sample.php is exposed and whether it contains live secrets"""
        url = f"{self.target_url}/wp-config-sample.php"
        resp = self._get(url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return

        text = resp.text
        if "DB_NAME" in text:
            # Check if someone filled real credentials into sample file
            if "database_name_here" not in text and "password_here" not in text and "DB_PASSWORD" in text:
                self._add_finding(
                    category="exposure",
                    title="Live Credentials in wp-config-sample.php",
                    description="wp-config-sample.php contains live database credentials rather than default placeholders.",
                    severity=Severity.CRITICAL,
                    confidence=0.95,
                    remediation="Remove or sanitize wp-config-sample.php immediately. Rotate database credentials.",
                    raw_data={"url": url, "content_redacted": True}
                )
            else:
                self._add_finding(
                    category="information_disclosure",
                    title="wp-config-sample.php Accessible",
                    description="wp-config-sample.php is publicly readable. While it contains default placeholders, "
                                "it confirms the underlying WordPress file structure.",
                    severity=Severity.LOW,
                    confidence=0.85,
                    remediation="Delete wp-config-sample.php from the webroot.",
                    raw_data={"url": url}
                )

    def _check_install_php(self):
        """Check if install.php is accessible"""
        url = f"{self.target_url}/wp-admin/install.php"
        resp = self._get(url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return
        text = resp.text or ""
        text_lower = text.lower()
        if "already installed" in text_lower:
            self._add_finding(
                category="exposure",
                title="install.php Accessible (Already Installed)",
                description="wp-admin/install.php is publicly accessible. While WordPress reports "
                            "already installed, this endpoint should be blocked.",
                severity=Severity.LOW,
                confidence=0.7,
                remediation="Block access to install.php via .htaccess or server rules.",
            )
            return
        # Require WP install wizard markers — generic "setup"/"install" prose alone is not enough
        is_real_setup = (
            '<form id="setup"' in text_lower
            or "name=\"weblog_title\"" in text_lower
            or "name='weblog_title'" in text_lower
            or "wp-admin/install.php?step=" in text_lower
            or ("wordpress" in text_lower and "language" in text_lower and "install" in text_lower
                and ("user_login" in text_lower or "admin_email" in text_lower or "weblog_title" in text_lower))
        )
        if is_real_setup:
            self._add_finding(
                category="exposure",
                title="WordPress Installation Page Exposed",
                description="The WordPress installation wizard is accessible. "
                            "An attacker could potentially reinstall WordPress.",
                severity=Severity.CRITICAL,
                confidence=0.9,
                remediation="Complete the installation or block access to install.php immediately.",
            )

    def _check_setup_config(self):
        """wp-admin/setup-config.php on a site whose wp-config.php does not exist yet:
        anyone can point the site at a database they control and take it over."""
        url = f"{self.target_url}/wp-admin/setup-config.php"
        resp = self._get(url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return
        text_lower = (resp.text or "").lower()
        if "already exists" in text_lower:
            return  # configured site: WordPress refuses to run the wizard
        wizard = (
            "setup-config.php?step=" in text_lower
            or ('name="dbname"' in text_lower and 'name="uname"' in text_lower)
            or ("wp-config.php" in text_lower and 'id="language"' in text_lower)
        )
        if wizard:
            self._add_finding(
                category="exposure",
                title="WordPress Setup Wizard Exposed (setup-config.php)",
                description=(
                    "wp-admin/setup-config.php runs the configuration wizard: wp-config.php has not been "
                    "created. Anyone can enter the details of a database they control, then install "
                    "WordPress with their own administrator and run code on the server."
                ),
                severity=Severity.CRITICAL,
                confidence=0.9,
                remediation="Finish the installation now, or remove the WordPress files from the public web root "
                            "until it is configured.",
                reference="https://developer.wordpress.org/advanced-administration/before-install/howto-install/",
                raw_data={"url": url, "vulnerability_id": "exposure:setup-config"},
            )

    def _check_upgrade_php(self):
        """wp-admin/upgrade.php asking for a database update: anyone can start it."""
        url = f"{self.target_url}/wp-admin/upgrade.php"
        resp = self._get(url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return
        text_lower = (resp.text or "").lower()
        if "database update required" in text_lower and "upgrade.php?step=1" in text_lower:
            self._add_finding(
                category="exposure",
                title="WordPress Database Update Pending (upgrade.php)",
                description=(
                    "wp-admin/upgrade.php reports \"Database Update Required\": the files were updated but the "
                    "database was not. The update can be started by any visitor, and until it runs the site "
                    "may behave unpredictably."
                ),
                severity=Severity.MEDIUM,
                confidence=0.85,
                remediation="Log in to wp-admin and run the database update, then block wp-admin/upgrade.php "
                            "for unauthenticated visitors.",
                raw_data={"url": url, "vulnerability_id": "exposure:upgrade-php"},
            )

    TIMTHUMB_PATHS = ("timthumb.php", "thumb.php", "lib/timthumb.php", "scripts/timthumb.php",
                      "includes/timthumb.php", "functions/timthumb.php")
    TIMTHUMB_FIXED = (2, 8, 14)

    def _check_timthumb(self):
        """TimThumb image scripts bundled in old themes: 2.8.13 and older allow
        remote code execution (CVE-2011-4106, WebShot)."""
        home = self._get(self.target_url)
        themes = []
        for slug in re.findall(r"/wp-content/themes/([A-Za-z0-9_-]+)/", (home.text or "") if home else ""):
            if slug not in themes:
                themes.append(slug)
        for theme in themes[:2]:
            for path in self.TIMTHUMB_PATHS:
                url = f"{self.target_url}/wp-content/themes/{theme}/{path}"
                resp = self._get(url)
                # TimThumb answers 400 "no image specified" when called without ?src=.
                if resp is None or resp.status_code not in (200, 400):
                    continue
                body = resp.text or ""
                # Its own error page, not a page that merely links to thumbnails.
                if not re.search(r"A TimThumb error has occ?urr?ed|TimThumb version\s*:", body, re.I):
                    continue
                m = re.search(r"TimThumb version\s*:\s*(\d+(?:\.\d+)+)", body, re.I)
                version = m.group(1) if m else None
                parts = tuple(int(x) for x in version.split(".")) if version else None
                vulnerable = parts is None or parts < self.TIMTHUMB_FIXED
                self._add_finding(
                    category="exposure",
                    title=f"TimThumb Script Exposed{f' ({version})' if version else ''}",
                    description=(
                        f"The theme {theme} ships TimThumb at {url}"
                        + (f" (version {version})" if version else " (version not shown)")
                        + ". " + ("TimThumb 2.8.13 and older let attackers fetch and run remote files "
                                  "(CVE-2011-4106) or run commands through WebShot." if vulnerable else
                                  "This release fixes the known code execution flaws, but the script is "
                                  "unmaintained since 2014.")
                    ),
                    severity=Severity.HIGH if vulnerable else Severity.LOW,
                    confidence=0.9 if version else 0.7,
                    remediation="Remove TimThumb from the theme (use WordPress image sizes instead), or update the "
                                "theme to a release without it.",
                    reference="https://nvd.nist.gov/vuln/detail/CVE-2011-4106",
                    raw_data={"url": url, "theme": theme, "timthumb_version": version,
                              "cve": "CVE-2011-4106" if vulnerable else None, "reports_cve": vulnerable,
                              "vulnerability_id": f"exposure:timthumb:{theme}"},
                    cve_id="CVE-2011-4106" if vulnerable else None,
                )
                return

    def _check_readme_license(self):
        """Check for readme.html and license.txt which may reveal version"""
        for path in ["readme.html", "license.txt"]:
            url = f"{self.target_url}/{path}"
            resp = self._get(url)
            if resp is not None and resp.status_code == 200 and not self._is_soft_404(resp):
                # Themed catch-all pages often say "WordPress": require the
                # text that only the stock core file contains.
                body = resp.text or ""
                if "wordpress" in body.lower() and any(marker in body for marker in _CORE_FILE_MARKERS[path]):
                    ver = None
                    ver_match = re.search(r"Version\s+([\d.]+)", resp.text)
                    if ver_match:
                        ver = ver_match.group(1)
                    self._add_finding(
                        category="information_disclosure",
                        title=f"WordPress {path} Accessible",
                        description=f"{path} is publicly readable and confirms WordPress installation."
                                    + (f" Version reference found: {ver}" if ver else ""),
                        severity=Severity.LOW,
                        confidence=0.8,
                        remediation=f"Delete or block access to {path} via server configuration.",
                        raw_data={"path": path, "version": ver}
                    )

    def _check_directory_listing(self):
        """Check for directory listing on common WP directories"""
        dirs = ["wp-content/uploads/", "wp-content/plugins/", "wp-content/themes/"]
        for d in dirs:
            url = f"{self.target_url}/{d}"
            resp = self._get(url)
            if not resp:
                continue
            if resp.status_code == 200:
                if "<title>Index of" in resp.text or "Parent Directory" in resp.text:
                    self._add_finding(
                        category="exposure",
                        title=f"Directory Listing Enabled: /{d}",
                        description=f"Directory listing is enabled on /{d}. "
                                    f"Attackers can browse all files in this directory.",
                        severity=Severity.MEDIUM,
                        confidence=0.95,
                        remediation="Disable directory listing in web server config. "
                                    "Apache: Options -Indexes. Nginx: autoindex off;",
                        raw_data={"url": url}
                    )

    def _check_wp_cron(self):
        """Check if wp-cron.php is publicly accessible"""
        url = f"{self.target_url}/wp-cron.php"
        resp = self._get(url)
        if not resp or resp.status_code != 200 or self._is_soft_404(resp):
            return
        body = resp.content or b""
        content_type = (resp.headers.get("content-type") or "").lower()
        text = (resp.text or "").lstrip()
        # Genuine wp-cron.php typically returns empty body or minimal non-document output
        looks_like_html_doc = text.lower().startswith("<!doctype") or text.lower().startswith("<html")
        if looks_like_html_doc and len(body) > 200:
            return
        if "text/html" in content_type and looks_like_html_doc:
            return
        self._add_finding(
            category="exposure",
            title="wp-cron.php Publicly Accessible",
            description="wp-cron.php is accessible. On high-traffic sites this can be used for DoS. "
                        "It also reveals that WordPress is installed.",
            severity=Severity.LOW,
            confidence=0.7,
            remediation="Disable wp-cron via wp-config.php (define('DISABLE_WP_CRON', true)) "
                        "and use a system cron job instead. Block public access via .htaccess.",
        )
