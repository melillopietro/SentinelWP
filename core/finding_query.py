"""Shared vocabulary for querying findings.

Both persistence backends (SQLite in ``core.repository`` and PostgreSQL in
``core.db.repositories.finding_repo``) build their WHERE / ORDER BY / GROUP BY
clauses from these definitions, so a filter or a sort means the same thing on
either database.
"""
from typing import Optional, Tuple

# The "Critical & High (P1 / KEV)" view: anything critical or high, anything in
# the P1 priority band, and anything on the CISA KEV list.
URGENT_SEVERITIES = ("critical", "high")
URGENT_PRIORITY_BAND = "P1"

# Severity rank used to sort by severity (higher = worse).
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# Public sort keys accepted by /findings and /api/v1/findings.
SORT_KEYS = ("priority", "severity", "sla", "discovered")
DEFAULT_SORT = "priority"

# Columns that may be aggregated with count_findings_by().
GROUPABLE_COLUMNS = ("sla_status", "status", "severity", "priority_band", "category")

# Finding statuses that no longer count as open exposure.
CLOSED_STATUSES = ("REMEDIATED", "VERIFIED", "CLOSED", "FALSE_POSITIVE", "RESOLVED")

# Page-size bounds shared by every paginated UI/API route.
MAX_PAGE_SIZE = 200


def normalize_sort(sort: Optional[str], direction: Optional[str] = None) -> Tuple[str, str]:
    """Return a whitelisted ``(sort_key, "asc"|"desc")`` pair.

    Unknown keys fall back to the default ordering. The default direction is the
    one a triager expects: worst first for severity/priority, soonest due first
    for SLA, newest first for discovery date.
    """
    key = str(sort or "").strip().lower()
    if key not in SORT_KEYS:
        key = DEFAULT_SORT
    d = str(direction or "").strip().lower()
    if d not in ("asc", "desc"):
        d = "asc" if key == "sla" else "desc"
    return key, d


def parse_page_args(args, default_page_size: int = 50, max_page_size: int = MAX_PAGE_SIZE) -> Tuple[int, int]:
    """Parse ``page`` / ``page_size`` from a request-args mapping, safely.

    Non-numeric values fall back to the defaults; ``page`` is at least 1 and
    ``page_size`` is clamped to ``1..max_page_size``.
    """
    def _int(name: str, default: int) -> int:
        raw = args.get(name)
        if raw is None or str(raw).strip() == "":
            return default
        try:
            return int(str(raw).strip())
        except (TypeError, ValueError):
            return default

    page = max(1, _int("page", 1))
    page_size = min(max_page_size, max(1, _int("page_size", default_page_size)))
    # Guard against absurd offsets (page * page_size overflowing SQLite's int64).
    page = min(page, 1_000_000)
    return page, page_size
