"""
Passive DNS Security Posture Scanner (SPF & DMARC)
- Uses public Google DNS-over-HTTPS (DoH) API to query TXT records
- Checks for existence and validity of SPF (Sender Policy Framework) record
- Checks for existence and enforcement level of DMARC record
"""
from urllib.parse import urlparse
from scanners.base import BaseScanner
from core.models import Severity


class DNSScanner(BaseScanner):
    # Third-party lookups only (WHOIS servers / DNS-over-HTTPS): keeps running
    # when the target itself stopped answering.
    REQUIRES_TARGET = False

    def scan(self) -> list:
        parsed = urlparse(self.target_url)
        domain = parsed.hostname or self.target_url
        if not domain:
            return self.findings
        if domain.lower().startswith("www."):
            domain = domain[4:]

        # Skip SPF/DMARC checks for IP addresses and local/internal hosts
        # IP literals and non-FQDN development hosts do not publish email SPF/DMARC DNS records.
        if self._is_ip_or_local(domain):
            self._log("Skipping DNS SPF/DMARC check: target is IP literal or local host", domain=domain)
            return self.findings

        self._log("Starting DNS security check", domain=domain)
        self._check_spf(domain)
        self._check_dmarc(domain)
        return self.findings

    @staticmethod
    def _is_ip_or_local(hostname: str) -> bool:
        import ipaddress
        clean_host = hostname.strip("[]")
        try:
            ipaddress.ip_address(clean_host)
            return True
        except ValueError:
            pass
        lower_host = clean_host.lower()
        if lower_host in ("localhost", "127.0.0.1", "::1"):
            return True
        if lower_host.endswith((".local", ".internal", ".test", ".invalid", ".example", ".lan")):
            return True
        return False

    def _query_doh_txt(self, name: str) -> list:
        """Query DNS TXT records using Google's DNS-over-HTTPS API."""
        url = f"https://dns.google/resolve?name={name}&type=TXT"
        try:
            # Third-party resolver: always verify TLS, or the answers could be forged in transit.
            resp = self._get(url, timeout=5, verify=True)
            if resp and resp.status_code == 200:
                data = resp.json()
                records = []
                for answer in data.get("Answer", []):
                    if answer.get("type") == 16:  # TXT record type
                        val = answer.get("data", "")
                        # Google DoH might wrap TXT records in quotes
                        records.append(val.strip('"'))
                return records
        except Exception as e:
            self._log(f"DoH query failed for {name}: {str(e)}")
        return []

    def _check_spf(self, domain: str):
        records = self._query_doh_txt(domain)
        spf_records = [r for r in records if r.lower().startswith("v=spf1")]
        
        if not spf_records:
            self._add_finding(
                category="email_security",
                title="Missing SPF Record",
                description=f"Domain {domain} is missing an SPF (Sender Policy Framework) TXT record. "
                            "Spammers can spoof email originating from this domain, damaging brand reputation.",
                severity=Severity.HIGH,
                confidence=0.95,
                remediation="Create a TXT record for the domain with a valid SPF configuration (e.g., 'v=spf1 include:_spf.example.com ~all').",
                reference="https://support.google.com/a/answer/33786",
                raw_data={"spf_present": False}
            )
        else:
            self._add_finding(
                category="email_security",
                title="SPF Record Configured",
                description=f"Domain {domain} has SPF configured: '{spf_records[0]}'",
                severity=Severity.INFO,
                confidence=0.95,
                remediation="Ensure the SPF records accurately reflect all authorized sending IPs and services.",
                raw_data={"spf_present": True, "spf_record": spf_records[0]}
            )

    def _check_dmarc(self, domain: str):
        dmarc_domain = f"_dmarc.{domain}"
        records = self._query_doh_txt(dmarc_domain)
        dmarc_records = [r for r in records if r.lower().startswith("v=dmarc1")]
        
        if not dmarc_records:
            self._add_finding(
                category="email_security",
                title="Missing DMARC Record",
                description=f"Domain {domain} is missing a DMARC record. "
                            "This increases vulnerability to email phishing, spoofing, and brand abuse.",
                severity=Severity.HIGH,
                confidence=0.95,
                remediation="Add a TXT record at _dmarc.yourdomain.com with policy settings, e.g., 'v=DMARC1; p=quarantine; pct=100; rua=mailto:security@yourdomain.com'.",
                reference="https://dmarc.org/",
                raw_data={"dmarc_present": False}
            )
        else:
            record = dmarc_records[0]
            # Parse the policy tag p=... (not sp=, the subdomain policy)
            tags = {}
            for part in record.split(";"):
                key, _, value = part.strip().partition("=")
                if key:
                    tags[key.strip().lower()] = value.strip().lower()
            p = tags.get("p") if tags.get("p") in ("none", "quarantine", "reject") else "unknown"

            desc = f"DMARC record found for {domain}: '{record}'. Policy is set to '{p}'."
            if p == "reject":
                severity = Severity.INFO
                desc += " Unauthenticated mail claiming to be from this domain is rejected: full spoofing protection."
                remediation = "No action needed. Keep monitoring the aggregate (rua) reports."
            elif p == "quarantine":
                severity = Severity.LOW
                desc += " Unauthenticated mail is sent to spam rather than rejected."
                remediation = ("Once the aggregate (rua) reports confirm that all legitimate mail passes SPF/DKIM "
                               "alignment, move to 'p=reject' for full protection against domain spoofing.")
            else:
                severity = Severity.MEDIUM
                if p == "none":
                    desc += " A policy of 'none' does not block or quarantine unauthorized emails (only monitor)."
                remediation = ("Move the policy to 'p=quarantine' and then 'p=reject' once the aggregate (rua) "
                               "reports confirm that legitimate mail passes, to prevent domain spoofing.")

            self._add_finding(
                category="email_security",
                title=f"DMARC Configured (Policy: {p.upper()})",
                description=desc,
                severity=severity,
                confidence=0.95,
                remediation=remediation,
                reference="https://dmarc.org/",
                raw_data={"dmarc_present": True, "dmarc_record": record, "policy": p}
            )
