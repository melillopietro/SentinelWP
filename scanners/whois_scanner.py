"""
WordPress WHOIS Reconnaissance Scanner
- Queries TLD WHOIS servers natively on port 43 (no external dependencies)
- Extracts Domain Registrar and Expiry Date
- Attaches WHOIS information to ScanResult
"""
import re
import socket
from datetime import date, datetime, timezone
from typing import Optional
from urllib.parse import urlparse
from scanners.base import BaseScanner
from core.models import Severity


def get_root_domain(hostname: str) -> str:
    """Extract root domain to query WHOIS (e.g. sub.example.com -> example.com)"""
    if not hostname:
        return ""
    # Remove www.
    if hostname.lower().startswith("www."):
        hostname = hostname[4:]
    
    parts = hostname.split('.')
    if len(parts) > 2:
        # Common multi-level TLD checks
        if parts[-2] in ("co", "com", "net", "org", "edu", "gov", "mil", "ac"):
            return ".".join(parts[-3:])
        else:
            return ".".join(parts[-2:])
    return hostname


def query_whois_raw(domain: str) -> str:
    """Natively query WHOIS servers on port 43."""
    if not domain:
        return ""
    try:
        # 1. Query IANA for the TLD WHOIS server
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(("whois.iana.org", 43))
        s.sendall(f"{domain}\r\n".encode("utf-8"))
        
        response = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response += chunk
        s.close()
        
        res_text = response.decode("utf-8", errors="ignore")
        
        # 2. Extract refer whois server
        refer = None
        for line in res_text.splitlines():
            line_str = line.strip().lower()
            if line_str.startswith("refer:") or line_str.startswith("whois:"):
                refer = line.split(":", 1)[1].strip()
                break
        
        if refer:
            # 3. Query the specific WHOIS server
            s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s2.settimeout(5)
            s2.connect((refer, 43))
            s2.sendall(f"{domain}\r\n".encode("utf-8"))
            
            response2 = b""
            while True:
                chunk = s2.recv(4096)
                if not chunk:
                    break
                response2 += chunk
            s2.close()
            return response2.decode("utf-8", errors="ignore")
        
        return res_text
    except Exception as e:
        return f"WHOIS query failed: {str(e)}"


def parse_whois_data(raw_text: str) -> dict:
    """Parse Registrar and Expiry Date from WHOIS raw response."""
    registrar = None
    expiry = None
    lines = raw_text.splitlines()
    for i, line in enumerate(lines):
        line_lower = line.lower().strip()
        
        # Check for Expire Date / Expiry Date / Expiration Date / Expires
        if any(x in line_lower for x in ("expire date", "expiry date", "expiration date", "expires", "expire", "paid-till", "record expires on")):
            if ":" in line:
                parts = line.split(":", 1)
                if len(parts) > 1:
                    val = parts[1].strip()
                    cleaned = val.split("T")[0].split(" ")[0].strip()
                    if cleaned and not expiry:
                        expiry = cleaned
                        
        # Check for Registrar
        if "registrar" in line_lower:
            has_val = False
            if ":" in line:
                parts = line.split(":", 1)
                if len(parts) > 1:
                    val = parts[1].strip()
                    if val and not val.lower().startswith("http") and not val.endswith(".net") and not val.endswith(".com"):
                        if not registrar:
                            registrar = val
                            has_val = True
            
            if not has_val:
                # Look ahead up to 5 lines for Organization or Name
                for j in range(i+1, min(i+6, len(lines))):
                    sub_line = lines[j].strip()
                    sub_lower = sub_line.lower()
                    if "organization:" in sub_lower or "name:" in sub_lower:
                        sub_parts = sub_line.split(":", 1)
                        if len(sub_parts) > 1:
                            val = sub_parts[1].strip()
                            if val and not registrar:
                                registrar = val
                                break
                                
    return {
        "registrar": registrar or "Unknown",
        "expiry": expiry or "Unknown"
    }


_EXPIRY_FORMATS = ("%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y", "%Y%m%d")

# A registration this close to its expiry date gets a finding; .it/.eu and
# most registrars auto-renew, so it is a reminder to check, not proof of risk.
EXPIRY_WARNING_DAYS = 30
EXPIRY_URGENT_DAYS = 7


def parse_expiry_date(value: str) -> Optional[date]:
    """'2026-12-15', '15-Dec-2026', '2026.12.15'… as a date; None if unparseable."""
    if not value or value == "Unknown":
        return None
    for fmt in _EXPIRY_FORMATS:
        try:
            return datetime.strptime(value.strip(), fmt).date()
        except ValueError:
            continue
    return None


# EPP domain statuses (RFC 3915) as WHOIS prints them, lower-cased and without spaces.
_RENEWED_STATUSES = ("autorenewperiod", "renewperiod")
_DELETION_STATUSES = ("redemptionperiod", "pendingdelete")


def parse_domain_statuses(raw_text: str) -> set:
    """Every EPP status in a WHOIS answer: 'Status: ok / autoRenewPeriod',
    'Domain Status: clientTransferProhibited https://icann.org/epp#…'."""
    statuses = set()
    for line in (raw_text or "").splitlines():
        key, sep, value = line.partition(":")
        if not sep or "status" not in key.lower():
            continue
        value = re.sub(r"https?://\S+", " ", value)
        for token in re.split(r"[\s/,]+", value.strip()):
            token = token.strip().lower()
            if token:
                statuses.add(token)
    return statuses


def is_whois_failure(raw_text: str) -> bool:
    return not raw_text or raw_text.startswith("WHOIS query failed")


class WhoisScanner(BaseScanner):
    # Third-party lookups only (WHOIS servers / DNS-over-HTTPS): keeps running
    # when the target itself stopped answering.
    REQUIRES_TARGET = False

    def scan(self) -> list:
        parsed = urlparse(self.target_url)
        hostname = parsed.hostname or self.target_url
        root_domain = get_root_domain(hostname)
        
        self._log("Starting WHOIS lookup", domain=root_domain)
        
        raw_text = query_whois_raw(root_domain)
        if is_whois_failure(raw_text):
            self._add_finding(
                category="information_disclosure",
                title="WHOIS Lookup Unavailable",
                description=(
                    f"The WHOIS lookup for {root_domain} did not answer, so registrar and "
                    "expiry date could not be checked."
                ),
                severity=Severity.INFO,
                confidence=1.0,
                remediation="Check the domain registration and expiry date with your registrar.",
                raw_data={"whois_error": (raw_text or "")[:300], "domain": root_domain},
            )
            return self.findings
        parsed_info = parse_whois_data(raw_text)
        
        registrar = parsed_info["registrar"]
        expiry = parsed_info["expiry"]
        whois_str = f"{registrar} (Expires: {expiry})" if registrar != "Unknown" or expiry != "Unknown" else "Unknown"
        
        self._add_finding(
            category="information_disclosure",
            title="WHOIS Information Retrieved",
            description=f"WHOIS lookup succeeded for {root_domain}. Registrar: {registrar} | Expiration Date: {expiry}.",
            severity=Severity.INFO,
            confidence=1.0,
            remediation="No remediation needed. Keep domain registration details updated.",
            raw_data={
                "whois_info": whois_str,
                "registrar": registrar,
                "expiry_date": expiry,
                "raw_whois": raw_text[:2000] # Cap size
            }
        )
        self._add_expiry_finding(root_domain, expiry, statuses=parse_domain_statuses(raw_text))
        return self.findings

    def _add_expiry_finding(self, root_domain: str, expiry: str, today: Optional[date] = None,
                            statuses: Optional[set] = None) -> None:
        statuses = statuses or set()
        expires_on = parse_expiry_date(expiry)
        if any(s in statuses for s in _DELETION_STATUSES):
            self._add_finding(
                category="configuration",
                title="Domain Registration Expired (Pending Deletion)",
                description=(
                    f"WHOIS reports {root_domain} in the registry's redemption or pending-delete state: "
                    "the registration was not renewed. The site, its e-mail and its certificates will stop "
                    "working, and the name can then be registered by someone else."
                ),
                severity=Severity.HIGH,
                confidence=0.95,
                remediation="Restore the domain through the registrar immediately (redemption fees may apply).",
                raw_data={"domain": root_domain, "statuses": sorted(statuses),
                          "expiry_date": expires_on.isoformat() if expires_on else None,
                          "vulnerability_id": "domain-registration-expiry",
                          "location": f"domain:{root_domain}"},
            )
            return
        if any(s in statuses for s in _RENEWED_STATUSES):
            # The registry renewed it at the expiry date (.it, .eu and many
            # gTLDs do); WHOIS can show the old date for a few days.
            return
        if expires_on is None:
            return
        today = today or datetime.now(timezone.utc).date()
        days_left = (expires_on - today).days
        if days_left > EXPIRY_WARNING_DAYS:
            return
        if days_left < 0:
            title = "Domain Registration Past Its Expiry Date"
            when = f"{-days_left} day(s) ago ({expires_on.isoformat()})"
            severity = Severity.HIGH
        else:
            title = "Domain Registration Expiring Soon"
            when = "today" if days_left == 0 else f"in {days_left} day(s) ({expires_on.isoformat()})"
            severity = Severity.MEDIUM if days_left <= EXPIRY_URGENT_DAYS else Severity.LOW
        self._add_finding(
            category="configuration",
            title=title,
            description=(
                f"WHOIS reports that the registration of {root_domain} expires {when}. "
                "Many registrars renew automatically; if this one does not, the site, its e-mail "
                "and its certificates stop working and the name can be registered by someone else."
            ),
            severity=severity,
            confidence=0.9,
            remediation="Confirm with the registrar that the domain is renewed (enable auto-renew).",
            raw_data={
                "domain": root_domain,
                "expiry_date": expires_on.isoformat(),
                "days_left": days_left,
                "vulnerability_id": "domain-registration-expiry",
                "location": f"domain:{root_domain}",
            },
        )
