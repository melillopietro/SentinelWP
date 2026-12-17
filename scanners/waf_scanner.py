"""
WAF (Web Application Firewall) Detection Scanner
Fingerprints common WAFs via response headers and behavior
"""
from scanners.base import BaseScanner
from scanners.scan_context import challenge_vendor
from core.models import Severity


WAF_SIGNATURES = {
    "cloudflare": {
        "headers": {"server": "cloudflare", "cf-ray": ""},
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
    },
    "sucuri": {
        "headers": {"server": "sucuri", "x-sucuri-id": ""},
        "cookies": ["sucuri_cloudproxy"],
    },
    "wordfence": {
        "headers": {},
        "cookies": ["wfwaf-authcookie"],
    },
    "akamai": {
        "headers": {"server": "akamai", "x-akamai-transformed": ""},
        "cookies": ["akamai_"],
    },
    "aws-waf": {
        "headers": {"x-amzn-requestid": "", "x-amz-cf-id": ""},
        "cookies": ["awsalb"],
    },
    "modsecurity": {
        "headers": {"server": "mod_security"},
        "cookies": [],
    },
    "imperva": {
        "headers": {"x-iinfo": ""},
        "cookies": ["incap_ses", "visid_incap"],
    },
    "f5-bigip": {
        "headers": {"server": "bigip", "x-cnection": ""},
        "cookies": ["bigipserver"],
    },
}


# Bodies of WAF / bot-protection challenge pages (often served with 403/429/503).
_CHALLENGE_MARKERS = (
    "cf-chl", "challenge-platform", "attention required", "just a moment",
    "captcha", "sucuri website firewall", "access denied", "request blocked",
    "incapsula incident", "wordfence",
)


def _is_block_response(resp) -> bool:
    if resp is None:
        return False
    if resp.status_code in (403, 406, 429, 501):
        return True
    if resp.status_code == 503:
        body = (getattr(resp, "text", "") or "")[:20000].lower()
        return any(marker in body for marker in _CHALLENGE_MARKERS)
    return False


class WAFScanner(BaseScanner):
    # The XSS test request is an active probe: safe-active / full only.
    ENABLE_ACTIVE_PROBE: bool = False

    def scan(self) -> list:
        self._detect_waf()
        return self.findings

    def _detect_waf(self):
        resp = self._get(self.target_url)
        if resp is None:
            return

        headers_lower = {k.lower(): v.lower() for k, v in resp.headers.items()}
        cookies_str = "; ".join(f"{c.name}={c.value}" for c in resp.cookies).lower()
        detected_wafs = []

        for waf_name, sigs in WAF_SIGNATURES.items():
            detected = False
            # Check headers
            for hdr_key, hdr_val in sigs.get("headers", {}).items():
                if hdr_key in headers_lower:
                    if not hdr_val or hdr_val in headers_lower.get(hdr_key, ""):
                        detected = True
                        break
            # Check cookies
            if not detected:
                for cookie_prefix in sigs.get("cookies", []):
                    if cookie_prefix.lower() in cookies_str:
                        detected = True
                        break
            if detected:
                detected_wafs.append(waf_name)

        # A challenge page on the homepage itself means something is filtering traffic.
        vendor = challenge_vendor(resp)
        if not detected_wafs and vendor and vendor != "bot protection":
            detected_wafs.append(vendor)
        elif not detected_wafs and _is_block_response(resp):
            detected_wafs.append("unknown-challenge")

        # Active probe before finalizing "No WAF" (avoids contradictory findings)
        actively_blocking = False
        blocked_resp = None
        if self.ENABLE_ACTIVE_PROBE:
            test_url = self.target_url + "/?s=<script>alert(1)</script>"
            blocked_resp = self._get(test_url)
            actively_blocking = _is_block_response(blocked_resp)

        if detected_wafs:
            self._add_finding(
                category="configuration",
                title="WAF Detected: " + ", ".join(detected_wafs),
                description="Web Application Firewall detected: " + ", ".join(detected_wafs) + ". "
                            "This may affect scan accuracy as some probes could be blocked.",
                severity=Severity.INFO,
                confidence=0.8,
                remediation="WAF presence is positive for security. Ensure rules are up to date.",
                raw_data={"wafs": detected_wafs}
            )
        elif not actively_blocking:
            passive_only = not self.ENABLE_ACTIVE_PROBE
            self._add_finding(
                category="configuration",
                title="No WAF Detected",
                description="No Web Application Firewall was detected. "
                            "The application may be directly exposed to attacks."
                            + (" (Passive check: headers and cookies only; a WAF that does not "
                               "identify itself may still be present.)" if passive_only else ""),
                # Not a vulnerability, a missing defence-in-depth layer; and in a
                # passive scan only an absence of signatures (no evidence).
                severity=Severity.INFO if passive_only else Severity.LOW,
                confidence=0.4 if passive_only else 0.6,
                remediation="Consider deploying a WAF (Cloudflare, Sucuri, AWS WAF, or ModSecurity).",
                raw_data={"wafs": []}
            )

        if actively_blocking:
            self._add_finding(
                category="configuration",
                title="WAF Actively Blocking Malicious Requests",
                description="The server returned HTTP " + str(blocked_resp.status_code) + " for a test XSS payload, "
                            "indicating active WAF protection.",
                severity=Severity.INFO,
                confidence=0.85,
                remediation="No action needed - WAF is actively protecting.",
                raw_data={"wafs": detected_wafs or ["unknown-active-block"]}
            )
