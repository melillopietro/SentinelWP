"""WHOIS: failed lookups are not reported as successes; near expiry is flagged."""
from datetime import date
from unittest.mock import patch

from core.models import Severity
from scanners.whois_scanner import WhoisScanner, parse_expiry_date

IT_WHOIS = "Domain:             example.it\nStatus:             {status}\nExpire Date:        {expiry}\n"


def _scan(expiry, today, status="ok"):
    scanner = WhoisScanner("https://www.example.it")
    original = WhoisScanner._add_expiry_finding
    with patch("scanners.whois_scanner.query_whois_raw", return_value=IT_WHOIS.format(expiry=expiry, status=status)), \
            patch.object(WhoisScanner, "_add_expiry_finding",
                         lambda self, domain, exp, statuses=None: original(self, domain, exp, today=today,
                                                                            statuses=statuses)):
        return scanner.scan()


def test_parse_expiry_date_formats():
    assert parse_expiry_date("2026-12-15") == date(2026, 12, 15)
    assert parse_expiry_date("15-Dec-2026") == date(2026, 12, 15)
    assert parse_expiry_date("2026.12.15") == date(2026, 12, 15)
    assert parse_expiry_date("Unknown") is None
    assert parse_expiry_date("soon") is None


def test_domain_expiring_today_is_medium():
    findings = _scan("2026-12-15", date(2026, 12, 15))
    expiry = [f for f in findings if f.title == "Domain Registration Expiring Soon"]
    assert len(expiry) == 1
    assert expiry[0].severity == Severity.MEDIUM
    assert expiry[0].raw_data["days_left"] == 0
    assert "today" in expiry[0].description


def test_domain_expiring_within_a_month_is_low():
    findings = _scan("2027-01-05", date(2026, 12, 15))
    expiry = [f for f in findings if f.title == "Domain Registration Expiring Soon"]
    assert expiry and expiry[0].severity == Severity.LOW


def test_far_expiry_and_past_expiry():
    assert not [f for f in _scan("2028-01-01", date(2026, 12, 15)) if "Domain Registration" in f.title]
    past = [f for f in _scan("2026-12-01", date(2026, 12, 15)) if "Domain Registration" in f.title]
    assert past and past[0].title == "Domain Registration Past Its Expiry Date"
    assert past[0].severity == Severity.HIGH


def test_failed_lookup_is_not_reported_as_success():
    scanner = WhoisScanner("https://example.com")
    with patch("scanners.whois_scanner.query_whois_raw", return_value="WHOIS query failed: timed out"):
        findings = scanner.scan()
    titles = [f.title for f in findings]
    assert titles == ["WHOIS Lookup Unavailable"]


def test_auto_renewed_domain_is_not_reported_expired():
    """studioajello.it the day after its date: 'Status: ok / autoRenewPeriod'."""
    findings = _scan("2026-12-15", date(2026, 12, 16), status="ok / autoRenewPeriod")
    assert not [f for f in findings if "Domain Registration" in f.title]


def test_domain_pending_deletion_is_high():
    findings = _scan("2026-11-01", date(2026, 12, 16), status="redemptionPeriod")
    titles = [f.title for f in findings if "Domain Registration" in f.title]
    assert titles == ["Domain Registration Expired (Pending Deletion)"]


def test_parse_domain_statuses_gtld_format():
    from scanners.whois_scanner import parse_domain_statuses

    raw = ("Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n"
           "Domain Status: autoRenewPeriod https://icann.org/epp#autoRenewPeriod\n")
    assert parse_domain_statuses(raw) == {"clienttransferprohibited", "autorenewperiod"}
