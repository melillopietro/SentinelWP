"""Dashboard portfolio view: per-site cards, same-mode deltas, unreachable sites."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from core.portfolio import area_chart, grade_tone, portfolio_overview, time_ago

NOW = datetime(2026, 12, 14, 15, 0, tzinfo=timezone.utc)


def _scan(sid, asset, started, score, grade, mode="passive", status="completed", url=None):
    return SimpleNamespace(id=sid, asset_id=asset, target_url=url or f"https://{asset}.example", started_at=started,
                           score=score, grade=grade, scan_mode=mode, status=status, is_wordpress=True,
                           wp_version="Unknown")


@pytest.fixture
def obs(monkeypatch):
    from core import repository

    data = {"p3": ["low"], "s1": ["critical", "high", "medium", "low", "info"]}
    monkeypatch.setattr(repository, "get_observations_for_scan", lambda sid, tenant_id=None: [
        SimpleNamespace(severity=v) for v in data.get(sid, [])])


def test_portfolio_cards_and_trend(obs):
    scans = [
        _scan("p1", "pm", "2026-12-14T10:00:00", 27.7, "B+"),
        _scan("p2", "pm", "2026-12-14T11:00:00", 7.3, "A+"),
        _scan("p3", "pm", "2026-12-14T14:00:00", 19.4, "A", mode="safe-active"),
        _scan("s1", "st", "2026-12-14T10:30:00", 72.6, "D", mode="safe-active"),
        _scan("s2", "st", "2026-12-14T12:30:00", None, "N/A", mode="safe-active"),
        _scan("x", "pm", "2026-12-14T14:30:00", None, None, status="running"),
    ]
    assets = [SimpleNamespace(id="pm", display_name="pietromelillo.com", hostname=None, canonical_url=None),
              SimpleNamespace(id="st", display_name="studio", hostname=None, canonical_url=None)]
    pf = portfolio_overview(scans, assets, now=NOW)
    pm, st = {s["key"]: s for s in pf["sites"]}["pm"], {s["key"]: s for s in pf["sites"]}["st"]
    # The only safe-active scan of pm is its own baseline: no delta against a passive scan.
    assert pm["grade"] == "A" and pm["change"] is None and pm["first_change"] is None
    assert pm["counts"]["low"] == 1 and pm["to_fix"] == 1 and pm["when"] == "1 h ago"
    # Unreachable: no score, but the issues of its last graded scan stay visible.
    assert st["score"] is None and st["tone"] == "na" and st["last_grade"] == "D"
    assert st["to_fix"] == 4 and st["counts"]["critical"] == 1
    assert pf["sites"][-1]["key"] == "st"  # sites that could not be assessed come last
    assert pf["score"] == round((19.4 + 72.6) / 2, 1) and pf["critical_high"] == 2
    assert pf["attention"] == 1 and pf["unreachable"] == 1 and len(pf["trend"]) == 4
    assert pf["chart"]["line"] and pf["chart"]["area"].startswith("M")


def test_same_mode_delta_and_helpers(obs):
    scans = [_scan("a", "pm", "2026-12-14T10:00:00", 27.7, "B+"),
             _scan("b", "pm", "2026-12-14T11:00:00", 20.0, "A"),
             _scan("c", "pm", "2026-12-14T12:00:00", 7.3, "A+")]
    site = portfolio_overview(scans, now=NOW)["sites"][0]
    assert site["change"] == -12.7 and site["first_change"] == -20.4 and site["compared_mode"] == "passive"
    assert grade_tone("A+") == "a" and grade_tone("E") == "f" and grade_tone("N/A") == "na"
    assert time_ago("2026-12-14T14:59:30", NOW) == "just now" and time_ago("2026-12-12T15:00:00", NOW) == "2 days ago"
    assert area_chart([])["line"] == "" and portfolio_overview([], now=NOW)["sites"] == []


def test_dashboard_renders_the_portfolio(monkeypatch, obs):
    from app import app

    scans = [_scan("a", "pm", "2026-12-14T10:00:00", 27.7, "B+"), _scan("b", "pm", "2026-12-14T11:00:00", 7.3, "A+")]
    with app.test_request_context("/"):
        from flask import render_template
        pf = portfolio_overview(scans, now=NOW)
        html = render_template("dashboard.html", portfolio=pf, scan_changes={"b": -20.4}, scans=scans, total=2,
                               completed=2, avg_score=17.5, filters={}, monitoring={}, metrics={},
                               business_units=[], selected_bu_id=None, dq_issues=[], active_tab="posture",
                               severity_counts={}, top_categories=[], top_vulnerable_sites=[], grade_distribution={},
                               auth_posture={}, scan_asset_ids={}, widget_catalog=[], widget_defaults=[])
    assert "Portfolio security posture" in html and 'data-widget-id="sites"' in html
    assert "pf-area-line" in html and "▼ 20.4" in html and 'data-widget-id="kpi_strip"' in html
