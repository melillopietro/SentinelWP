"""Step 6 regressions: risk score and priority bands.

- INFO findings and scanner errors are not risk;
- compromise indicators and REST API findings have a category multiplier;
- the category breakdown adds up to the raw total behind the score;
- marking a finding FALSE_POSITIVE rescores its scan;
- P1 is reachable for a critical, non-KEV finding.
"""
import math
import uuid

from core import repository
from core.models import Finding, ScanResult, ScanStatus, Severity, Tenant
from core.prioritization import calculate_priority_score
from core.risk_engine import (
    CATEGORY_MULTIPLIERS,
    compute_category_breakdown,
    compute_risk_score,
)


def _f(severity, category="exposure", confidence=1.0, **kw):
    return Finding(category=category, title=f"{category} {severity}", severity=Severity(severity),
                   confidence=confidence, **kw)


def test_info_findings_do_not_raise_the_score():
    assert compute_risk_score([_f("info") for _ in range(30)]) == (0.0, "A+")
    base, _ = compute_risk_score([_f("high")])
    with_info, _ = compute_risk_score([_f("high")] + [_f("info", "headers") for _ in range(10)])
    assert base == with_info


def test_scanner_errors_are_not_scored():
    error = Finding(category="error", title="Scanner Error: X", severity=Severity.HIGH, confidence=1.0)
    assert compute_risk_score([error]) == (0.0, "A+")


def test_compromise_and_rest_api_have_multipliers():
    assert CATEGORY_MULTIPLIERS["compromise_indicator"] > CATEGORY_MULTIPLIERS["exposure"]
    assert CATEGORY_MULTIPLIERS["rest_api"] > 1.0
    compromise, _ = compute_risk_score([_f("high", "compromise_indicator")])
    generic, _ = compute_risk_score([_f("high", "unknown_category")])
    assert compromise > generic


def test_breakdown_adds_up_to_the_score():
    findings = [
        _f("critical", "vulnerability_intelligence", 0.95),
        _f("high", "exposure"), _f("high", "exposure"), _f("medium", "exposure"),
        _f("medium", "headers", 0.9), _f("low", "headers"),
        _f("info", "information_disclosure"),
    ]
    breakdown = compute_category_breakdown(findings, confidence_threshold=0.3)
    raw = sum(c["weighted_score"] for c in breakdown.values())
    expected = round(100.0 * (1.0 - math.exp(-raw / 150.0)), 1)
    score, _ = compute_risk_score(findings, confidence_threshold=0.3, normalization_factor=150.0)
    assert abs(score - expected) <= 0.1
    assert breakdown["exposure"]["count"] == 3
    assert breakdown["exposure"]["max_severity"] == "high"


def test_false_positive_findings_are_not_scored():
    fp = _f("critical", status="FALSE_POSITIVE")
    assert compute_risk_score([fp]) == (0.0, "A+")


def test_marking_false_positive_rescores_the_scan():
    repository.init_db()
    tenant_id = f"t-score-{uuid.uuid4().hex[:6]}"
    repository.create_tenant(Tenant(id=tenant_id, name="Score", slug=f"score-{uuid.uuid4().hex[:12]}"))
    scan = ScanResult(tenant_id=tenant_id, target_url="https://score.test", status=ScanStatus.COMPLETED)
    finding = Finding(scan_id=scan.id, tenant_id=tenant_id, category="exposure", title="Debug log",
                      severity=Severity.CRITICAL, confidence=0.95, status="OPEN")
    scan.score, scan.grade = compute_risk_score([finding])
    repository.save_scan(scan)
    repository.save_finding(finding)
    assert repository.get_scan(scan.id, tenant_id=tenant_id).score > 0

    repository.transition_finding_status(finding.id, "FALSE_POSITIVE", "analyst-1", tenant_id=tenant_id,
                                         comment="catch-all page")

    rescored = repository.get_scan(scan.id, tenant_id=tenant_id)
    assert (rescored.score, rescored.grade) == (0.0, "A+")


def test_critical_non_kev_finding_can_reach_p1():
    score, band = calculate_priority_score(
        severity=Severity.CRITICAL, cvss_score=9.8, epss_score=0.8,
        kev=False, asset_criticality="tier1", asset_internet_facing=True,
    )
    assert score >= 65.0
    assert band == "P1"


def test_high_non_kev_finding_with_same_context_is_not_p1():
    _, band = calculate_priority_score(
        severity=Severity.HIGH, cvss_score=8.1, epss_score=0.8,
        kev=False, asset_criticality="tier1", asset_internet_facing=True,
    )
    assert band != "P1"
