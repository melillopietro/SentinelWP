"""
Risk scoring engine - enterprise grade
- Severity weighting with category multipliers
- Confidence threshold filtering
- Diminishing returns per category
- Exponential saturation normalization (0-100 scale)
- Letter grade mapping
"""
import math
from typing import Optional
from core.models import Severity
from config import CONFIDENCE_THRESHOLD, NORMALIZATION_FACTOR

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
    # Informational findings describe the site; they are not risk.
    Severity.INFO: 0.0,
}

CATEGORY_MULTIPLIERS = {
    "compromise_indicator": 1.5,
    "authentication": 1.4,
    "vulnerability_intelligence": 1.4,
    "enumeration": 1.3,
    "exposure": 1.3,
    "encryption": 1.2,
    "email_security": 1.0,
    "information_disclosure": 1.2,
    "rest_api": 1.1,
    "configuration": 1.1,
    "plugins": 1.1,
    "headers": 1.0,
}

# Diminishing returns inside a category: the n-th finding counts decay**n.
CATEGORY_DECAY = 0.7

# Categories that never contribute (scanner failures are not site risk).
EXCLUDED_CATEGORIES = frozenset({"error"})

# Triage outcomes that remove a finding from the score.
EXCLUDED_STATUSES = frozenset({"false_positive"})

GRADE_MAP = [
    (0, 15, "A+"),
    (15, 25, "A"),
    (25, 35, "B+"),
    (35, 45, "B"),
    (45, 55, "C+"),
    (55, 65, "C"),
    (65, 75, "D"),
    (75, 85, "E"),
    (85, 100, "F"),
]


def _get_grade(score: float) -> str:
    for low, high, grade in GRADE_MAP:
        if low <= score < high:
            return grade
    return "F"


def _severity(f) -> Severity:
    return f.severity if isinstance(f.severity, Severity) else Severity(f.severity)


def _status_value(f) -> str:
    status = getattr(f, "status", None)
    return str(getattr(status, "value", status) or "").lower()


def is_scored(f, confidence_threshold: float) -> bool:
    """Whether a finding enters the score (and the breakdown)."""
    if (f.category or "general") in EXCLUDED_CATEGORIES:
        return False
    if _status_value(f) in EXCLUDED_STATUSES:
        return False
    return f.confidence >= confidence_threshold


def _category_contributions(findings: list, confidence_threshold: float) -> dict:
    """{category: (contribution, [findings])} with decay and multiplier applied.

    Single source of truth for compute_risk_score and
    compute_category_breakdown, so the breakdown always adds up to the
    raw total behind the score.
    """
    grouped: dict = {}
    for f in findings:
        if not is_scored(f, confidence_threshold):
            continue
        grouped.setdefault(f.category or "general", []).append(f)

    out = {}
    for cat, items in grouped.items():
        weights = sorted(
            (SEVERITY_WEIGHTS.get(_severity(f), 0.0) * f.confidence for f in items),
            reverse=True,
        )
        decayed = sum(w * (CATEGORY_DECAY ** i) for i, w in enumerate(weights))
        out[cat] = (decayed * CATEGORY_MULTIPLIERS.get(cat, 1.0), items)
    return out


def compute_risk_score(
    findings: list,
    confidence_threshold: Optional[float] = None,
    normalization_factor: Optional[float] = None,
) -> tuple:
    """
    Returns (score: float 0-100, grade: str)
    Higher score = worse security posture.
    """
    if confidence_threshold is None:
        confidence_threshold = CONFIDENCE_THRESHOLD
    if normalization_factor is None:
        normalization_factor = NORMALIZATION_FACTOR

    contributions = _category_contributions(findings, confidence_threshold)
    raw_total = sum(c for c, _ in contributions.values())
    if raw_total <= 0:
        return (0.0, "A+")

    # Exponential saturation: score = 100 * (1 - e^(-raw/norm))
    score = 100.0 * (1.0 - math.exp(-raw_total / normalization_factor))
    score = round(min(100.0, max(0.0, score)), 1)
    return (score, _get_grade(score))


def compute_category_breakdown(
    findings: list,
    confidence_threshold: Optional[float] = None,
) -> dict:
    """
    Returns {category: {count, max_severity, weighted_score}}

    weighted_score is the category's actual contribution to the raw total
    (decay and multiplier included): the values add up to what the score
    is computed from.
    """
    if confidence_threshold is None:
        confidence_threshold = CONFIDENCE_THRESHOLD
    order = list(Severity)
    breakdown = {}
    for cat, (contribution, items) in _category_contributions(findings, confidence_threshold).items():
        max_sev = min((_severity(f) for f in items), key=order.index)
        breakdown[cat] = {
            "count": len(items),
            "max_severity": max_sev.value,
            "weighted_score": round(contribution, 2),
        }
    return breakdown
