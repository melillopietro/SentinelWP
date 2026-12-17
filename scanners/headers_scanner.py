"""
HTTP Security Headers & Configuration Scanner
- Missing security headers (as hardening recommendations, not WP-specific vulns)
- Unwanted information disclosure headers
- HTTPS redirect verification
- PHP error exposure detection
- Server version detail detection
"""
import re
from scanners.base import BaseScanner
from core.models import Severity


EXPECTED_HEADERS = {
    "Strict-Transport-Security": {
        "severity": Severity.MEDIUM,
        "description": "HSTS header missing. Browser may allow HTTP connections, enabling MITM attacks.",
        "remediation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
    },
    "Content-Security-Policy": {
        "severity": Severity.MEDIUM,
        "description": "CSP header missing. The site is more vulnerable to XSS and injection attacks.",
        "remediation": "Implement a Content-Security-Policy header appropriate for your site."
    },
    "X-Content-Type-Options": {
        "severity": Severity.MEDIUM,
        "description": "X-Content-Type-Options header missing. Browser may MIME-sniff responses.",
        "remediation": "Add header: X-Content-Type-Options: nosniff"
    },
    "X-Frame-Options": {
        "severity": Severity.MEDIUM,
        "description": "X-Frame-Options header missing. The site may be vulnerable to clickjacking.",
        "remediation": "Add header: X-Frame-Options: DENY (or SAMEORIGIN if framing is needed internally)."
    },
    "Referrer-Policy": {
        "severity": Severity.LOW,
        "description": "Referrer-Policy header missing. Full URL may be sent as referrer to third parties.",
        "remediation": "Add header: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "severity": Severity.LOW,
        "description": "Permissions-Policy header missing. Browser features are not explicitly restricted.",
        "remediation": "Add a Permissions-Policy header to restrict unnecessary browser features (camera, microphone, geolocation)."
    },
    "X-XSS-Protection": {
        "severity": Severity.LOW,
        "description": "X-XSS-Protection header missing (relevant for older browsers).",
        "remediation": "Modern browsers ignore this header and its filter could be abused; OWASP recommends "
                       "sending 'X-XSS-Protection: 0' and relying on a Content-Security-Policy."
    },
    "Cross-Origin-Opener-Policy": {
        "severity": Severity.LOW,
        "description": "Cross-Origin-Opener-Policy (COOP) header missing. Isolates top-level browsing context from cross-origin windows.",
        "remediation": "Add header: Cross-Origin-Opener-Policy: same-origin"
    },
    "Cross-Origin-Resource-Policy": {
        "severity": Severity.LOW,
        "description": "Cross-Origin-Resource-Policy (CORP) header missing. Restricts cross-origin resource reading and embedding.",
        "remediation": "Add header: Cross-Origin-Resource-Policy: same-origin (or same-site)"
    },
}

UNWANTED_HEADERS = {
    "Server": {
        "severity": Severity.LOW,
        "description": "Server header exposes the web server software.",
        "remediation": "Remove or obfuscate the Server header in your web server configuration."
    },
    "X-Powered-By": {
        "severity": Severity.LOW,
        "description": "X-Powered-By header exposes backend technology.",
        "remediation": "Remove the X-Powered-By header. PHP: expose_php = Off in php.ini."
    },
    "X-AspNet-Version": {
        "severity": Severity.LOW,
        "description": "X-AspNet-Version header exposes ASP.NET version.",
        "remediation": "Remove this header in web.config."
    },
}

# Patterns that indicate PHP errors exposed in page content (require PHP context)
_PHP_ERROR_PATTERNS = [
    r"(?:Fatal error|Parse error):\s+.*in\s+/.+\.php\s+on\s+line\s+\d+",
    r"(?:Warning|Notice|Deprecated):\s+.*in\s+/.+\.php\s+on\s+line\s+\d+",
    r"<b>(?:Fatal error|Warning|Notice|Parse error|Deprecated)</b>:\s+",
    r"Strict Standards:\s+.*in\s+/.+\.php",
    r"Stack trace:\s*#0\s+",
    r"Uncaught (?:Exception|Error):",
]


def _page_title(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", match.group(1)).strip().lower() if match else ""


class HeadersScanner(BaseScanner):
    def scan(self) -> list:
        resp = self._get(self.target_url)
        if resp is None:
            self._add_finding(
                category="headers",
                title="Unable to Retrieve Headers",
                description=f"Could not connect to {self.target_url} to analyze response headers.",
                severity=Severity.INFO,
                confidence=0.5,
            )
            return self.findings

        headers = {k.lower(): v for k, v in resp.headers.items()}

        # Check missing security headers (reported as hardening recommendations)
        has_csp = "content-security-policy" in headers
        final_url = (getattr(resp, "url", None) or self.target_url).lower()
        served_over_https = final_url.startswith("https://")
        # A 4xx/5xx page (WAF challenge, maintenance, error) is often served by
        # a CDN or error handler with different headers from the real site.
        error_page = resp.status_code >= 400
        for header, info in EXPECTED_HEADERS.items():
            if header.lower() in headers:
                continue
            # HSTS has no effect on plain-HTTP responses (no HTTPS is reported separately).
            if header == "Strict-Transport-Security" and not served_over_https:
                continue
            # X-XSS-Protection is deprecated when CSP is present (OWASP/MDN)
            if header == "X-XSS-Protection" and has_csp:
                continue
            severity = info["severity"]
            if header == "X-XSS-Protection":
                severity = Severity.INFO
            self._add_finding(
                category="headers",
                title=f"Missing Security Header: {header}",
                description=info["description"]
                            + " (Note: this is a general hardening recommendation, not a WordPress-specific vulnerability.)"
                            + (f" Evaluated on an HTTP {resp.status_code} response; the site's normal pages may differ."
                               if error_page else ""),
                severity=severity,
                confidence=0.4 if error_page else 0.9,
                remediation=info["remediation"],
                raw_data={"header": header, "present": False}
            )

        # Check unwanted headers
        for header, info in UNWANTED_HEADERS.items():
            if header.lower() in headers:
                value = headers[header.lower()]
                severity, description = info["severity"], f"{info['description']} Value: {value}"
                if header == "Server":
                    if re.search(r"\d", value or ""):
                        # Reported once, as "Server Banner Reveals Version Details".
                        continue
                    severity = Severity.INFO
                    description = (f"The Server header names the web server software ({value}) but no "
                                   "version; low value to an attacker.")
                self._add_finding(
                    category="headers",
                    title=f"Information Disclosure Header: {header}",
                    description=description,
                    severity=severity,
                    confidence=0.85,
                    remediation=info["remediation"],
                    raw_data={"header": header, "value": value}
                )

        # Server banner version detail check
        server_value = headers.get("server", "")
        if server_value and re.search(r'[\d.]+', server_value):
            self._add_finding(
                category="headers",
                title="Server Banner Reveals Version Details",
                description=f"The Server header contains version information: '{server_value}'. "
                            "This assists attackers in identifying exploitable software versions.",
                severity=Severity.MEDIUM,
                confidence=0.9,
                remediation="Configure the web server to suppress version numbers. "
                            "Apache: ServerTokens Prod. Nginx: server_tokens off;",
                raw_data={"server_banner": server_value}
            )

        # Check for EOL software
        self._check_eol_software(headers)

        # HTTPS redirect check
        self._homepage_body = getattr(resp, "text", "") or ""
        self._check_https_redirect()

        # PHP error detection in page body
        self._check_php_errors(resp.text)

        return self.findings

    def _check_eol_software(self, headers):
        """Check for EOL PHP or Web Server versions exposed in headers."""
        # 1. PHP Version check
        php_val = headers.get("x-powered-by", "")
        php_match = re.search(r"php/([\d.]+)", php_val, re.IGNORECASE)
        if php_match:
            version_str = php_match.group(1)
            try:
                major_minor = tuple(map(int, version_str.split(".")[:2]))
                if major_minor < (8, 2):
                    self._add_finding(
                        category="configuration",
                        title=f"Outdated/EOL PHP Version Detected: {version_str}",
                        description=f"The site is running an outdated or End-Of-Life (EOL) version of PHP ({version_str}). "
                                    "EOL versions no longer receive security updates, exposing the system to known vulnerabilities.",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        remediation="Upgrade the server's PHP version to PHP 8.2 or higher.",
                        reference="https://www.php.net/supported-versions.php",
                        raw_data={"php_version": version_str, "status": "EOL"}
                    )
            except ValueError:
                pass

        # 2. Apache Version check
        server_val = headers.get("server", "")
        apache_match = re.search(r"apache/([\d.]+)", server_val, re.IGNORECASE)
        if apache_match:
            version_str = apache_match.group(1)
            try:
                major_minor = tuple(map(int, version_str.split(".")[:2]))
                if major_minor < (2, 4):
                    self._add_finding(
                        category="configuration",
                        title=f"Outdated/EOL Apache Version Detected: {version_str}",
                        description=f"The server is running an outdated or EOL version of Apache Web Server ({version_str}).",
                        severity=Severity.HIGH,
                        confidence=0.9,
                        remediation="Upgrade Apache to the latest 2.4.x version.",
                        raw_data={"apache_version": version_str, "status": "EOL"}
                    )
            except ValueError:
                pass

    def _check_https_redirect(self):
        """Check if HTTP requests are properly redirected to HTTPS."""
        from urllib.parse import urlparse
        parsed = urlparse(self.target_url)
        if parsed.scheme == "https":
            # Test the HTTP version
            http_url = self.target_url.replace("https://", "http://", 1)
            resp = self._get(http_url, allow_redirects=False, optional_probe=True)
            if resp is None and self.target_unavailable() is None:
                self._add_finding(
                    category="headers",
                    title="HTTP (Port 80) Not Answering",
                    description="The plain-HTTP address of the site did not answer (timeout or refused "
                                "connection), so the HTTP to HTTPS redirect could not be checked. An HTTPS-only "
                                "site or a firewall dropping port 80 looks like this; visitors typing the address "
                                "without https:// may then fail to reach the site.",
                    severity=Severity.INFO,
                    confidence=0.7,
                    remediation="If the site should accept plain-HTTP visits, open port 80 and redirect it to HTTPS.",
                    raw_data={"url": http_url},
                )
            if resp:
                if resp.status_code in (301, 302, 307, 308):
                    location = resp.headers.get("Location", "")
                    if location.startswith("https://"):
                        self._add_finding(
                            category="headers",
                            title="HTTP to HTTPS Redirect Configured",
                            description=f"HTTP requests are properly redirected to HTTPS (HTTP {resp.status_code}).",
                            severity=Severity.INFO,
                            confidence=0.95,
                            remediation="No action needed — redirect is correctly configured.",
                            raw_data={"redirect_status": resp.status_code, "location": location}
                        )
                    else:
                        self._add_finding(
                            category="headers",
                            title="HTTP Redirect Does Not Point to HTTPS",
                            description=f"HTTP redirects to '{location}' which is not HTTPS.",
                            severity=Severity.HIGH,
                            confidence=0.85,
                            remediation="Configure redirect to use HTTPS URL.",
                            raw_data={"redirect_status": resp.status_code, "location": location}
                        )
                elif resp.status_code == 200 and self._serves_the_site(getattr(resp, "text", "") or ""):
                    self._add_finding(
                        category="headers",
                        title="No HTTP to HTTPS Redirect",
                        description="The site serves content over HTTP without redirecting to HTTPS. "
                                    "Users accessing via HTTP will have unencrypted connections.",
                        severity=Severity.HIGH,
                        confidence=0.9,
                        remediation="Add a redirect rule: Apache: RewriteRule ^(.*)$ https://%{HTTP_HOST}$1 [R=301,L]. "
                                    "Nginx: return 301 https://$server_name$request_uri;",
                        raw_data={"url": http_url, "status": resp.status_code},
                    )

    def _serves_the_site(self, http_body: str) -> bool:
        """True when the plain-HTTP 200 page is the site itself.

        A hosting placeholder, maintenance or WAF page answering 200 on port 80
        is not the site served without encryption, so it proves nothing about
        the redirect. A client-side redirect to HTTPS is not content either.
        """
        body = http_body.lower()
        if re.search(r'http-equiv=["\']?refresh[^>]*url=\s*https://', body) or \
                re.search(r'location(?:\.href)?\s*=\s*["\']https://', body):
            return False
        if "/wp-content/" in body or "/wp-includes/" in body:
            return True
        title = _page_title(body)
        return bool(title) and title == _page_title((getattr(self, "_homepage_body", "") or "").lower())

    def _check_php_errors(self, body: str):
        """Check if the page body contains PHP error messages."""
        errors_found = []
        for pattern in _PHP_ERROR_PATTERNS:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if matches:
                errors_found.extend(matches[:3])  # Limit to 3 matches per pattern

        if errors_found:
            self._add_finding(
                category="headers",
                title="PHP Error Messages Visible in Page Output",
                description=f"The page contains visible PHP error/warning messages ({len(errors_found)} found). "
                            "These may reveal file paths, database details, and application internals. "
                            "Examples: " + ", ".join(errors_found[:5]),
                severity=Severity.MEDIUM,
                confidence=0.85,
                remediation="Set display_errors = Off in php.ini for production. "
                            "Use error_log to log errors to a file instead. "
                            "In wp-config.php: define('WP_DEBUG_DISPLAY', false);",
                raw_data={"error_count": len(errors_found), "sample_patterns": errors_found[:5]}
            )
