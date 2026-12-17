"""Dashboards and reports: home dashboard, portfolio, business unit view,
executive report and vulnerability intelligence."""
import logging
from datetime import datetime, timezone
from flask import render_template, request, redirect, url_for, session, flash, jsonify, Response
from core import repository
from core.presentation import category_label
from core.risk_engine import _get_grade as grade_for_score
from core.finding_query import CLOSED_STATUSES, parse_page_args
from core.authorization import login_required, admin_required
from routes.blueprint import LegacyEndpointBlueprint

logger = logging.getLogger("sentinelwp.app")

bp = LegacyEndpointBlueprint("dashboards", __name__)


EXECUTIVE_REPORT_TOP_FINDINGS = 50


# --- Routes: Dashboard ---

ACTIONABLE_SEVERITIES = ("critical", "high", "medium", "low")


def _top_risk_categories(tenant_id: str, open_only: dict, limit: int = 5) -> list:
    """Finding classes ranked by open actionable findings (informational ones excluded),
    with their severity mix as bar segments: widths relative to the largest class."""
    by_slug: dict = {}
    for sev in ACTIONABLE_SEVERITIES:
        for raw, n in repository.count_findings_by(tenant_id, "category", dict(open_only, severity=sev)).items():
            slug = (raw or "general").strip().lower() or "general"
            entry = by_slug.setdefault(slug, {"label": category_label(slug), "slug": slug, "count": 0,
                                              "by_severity": dict.fromkeys(ACTIONABLE_SEVERITIES, 0)})
            entry["by_severity"][sev] += n
            entry["count"] += n
    rows = sorted(by_slug.values(), key=lambda e: (-e["count"], *(-e["by_severity"][s] for s in ACTIONABLE_SEVERITIES),
                                                   e["label"]))[:limit]
    top = max((r["count"] for r in rows), default=0) or 1
    for r in rows:
        r["pct"] = max(2, round(r["count"] * 100 / top))
        r["segments"] = [{"severity": s, "count": r["by_severity"][s], "pct": round(r["by_severity"][s] * 100 / r["count"])}
                         for s in ACTIONABLE_SEVERITIES if r["by_severity"][s]]
        r["mix"] = ", ".join(f"{seg['count']} {seg['severity']}" for seg in r["segments"])
    return rows

@bp.route("/")
@login_required
def dashboard():
    tenant_id = session.get("tenant_id", "default-tenant")
    filters = {
        "tenant_id": tenant_id,
        "target_url": request.args.get("target_url", "").strip(),
        "status": request.args.get("status", "").strip(),
        "scan_mode": request.args.get("scan_mode", "").strip(),
        "grade": request.args.get("grade", "").strip(),
        "is_wordpress": request.args.get("is_wordpress", "").strip(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
    }
    scans = repository.list_scans(limit=100, filters=filters)
    all_scans = repository.list_scans(limit=1000, filters={"tenant_id": tenant_id})
    total = len(all_scans)
    completed = len([s for s in all_scans if (s.status.value if hasattr(s.status, "value") else str(s.status)) == "completed"])
    avg_score = 0
    if completed > 0:
        scores = [s.score for s in all_scans if s.score is not None]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0

    # Sprint 4 Phase 4: monitoring dashboard data for enhanced dashboard panel
    monitoring_data = {}
    try:
        monitoring_data = repository.get_monitoring_dashboard(tenant_id)
    except Exception:
        pass  # Dashboard data is additive; never fail the main route

    active_tab = request.args.get("tab", "posture")
    selected_bu_id = request.args.get("business_unit_id")
    portfolio_metrics = {}
    business_units = []
    dq_issues = []
    try:
        portfolio_metrics = repository.get_portfolio_metrics(tenant_id, bu_id=selected_bu_id)
        business_units = repository.list_business_units(tenant_id)
        dq_issues = repository.list_data_quality_issues(tenant_id, unresolved_only=True)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    # Chart analytics for Posture Overview (fail-soft)
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    top_categories = []
    top_vulnerable_sites = []
    grade_distribution = {"A": 0, "B": 0, "C": 0, "D": 0, "E": 0, "F": 0}
    auth_posture = {"authorized": 0, "expired": 0, "unauthorized": 0, "pending": 0}
    try:
        open_only = {"exclude_statuses": CLOSED_STATUSES}
        for sev, n in repository.count_findings_by(tenant_id, "severity", open_only).items():
            sev = str(sev or "").lower()
            if sev in severity_counts:
                severity_counts[sev] += n
        top_categories = _top_risk_categories(tenant_id, open_only)

        tenant_assets = repository.list_assets(tenant_id=tenant_id, limit=100)
        vulnerable_sites = []
        for a in tenant_assets:
            score = getattr(a, "risk_score", None)
            grade = "N/A"
            if score is None:
                latest = repository.list_scans(
                    limit=1,
                    filters={"tenant_id": tenant_id, "asset_id": a.id, "status": "completed"},
                )
                if latest:
                    score = latest[0].score if latest[0].score is not None else 0.0
                    grade = latest[0].grade or "N/A"
                else:
                    score = 0.0
            else:
                # Same bands as the scan grade (core.risk_engine.GRADE_MAP).
                grade = grade_for_score(float(score))
            if score and float(score) > 0:
                vulnerable_sites.append({
                    "name": a.display_name or a.hostname or a.canonical_url,
                    "url": a.canonical_url,
                    "score": float(score),
                    "grade": grade,
                    "asset_id": a.id,
                })
        vulnerable_sites.sort(key=lambda x: x["score"], reverse=True)
        top_vulnerable_sites = vulnerable_sites[:5]

        for s in all_scans:
            st = s.status.value if hasattr(s.status, "value") else str(s.status)
            if st != "completed":
                continue
            g = (s.grade or "").strip().upper()[:1]
            if g in grade_distribution:
                grade_distribution[g] += 1

        for a in tenant_assets:
            auth = (getattr(a, "authorization_status", None) or "unauthorized").lower()
            if auth in auth_posture:
                auth_posture[auth] += 1
            else:
                auth_posture["unauthorized"] += 1
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    # Favicon map for recent scans (asset_id preferred, else hostname match)
    asset_by_host = {}
    try:
        for a in repository.list_assets(tenant_id=tenant_id, limit=500):
            host = (getattr(a, "hostname", None) or "").lower()
            if host:
                asset_by_host[host] = a.id
            try:
                from urllib.parse import urlparse
                h = (urlparse(a.canonical_url).hostname or "").lower()
                if h:
                    asset_by_host[h] = a.id
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)
    scan_asset_ids = {}
    for s in scans:
        aid = getattr(s, "asset_id", None)
        if aid:
            scan_asset_ids[s.id] = aid
            continue
        try:
            from urllib.parse import urlparse
            h = (urlparse(s.target_url or "").hostname or "").lower()
            if h and h in asset_by_host:
                scan_asset_ids[s.id] = asset_by_host[h]
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    from core.dashboard_widgets import widget_catalog_for_template, default_enabled_ids

    # Portfolio hero, site cards and the score change of each recent scan (fail-soft).
    portfolio, scan_changes = None, {}
    try:
        from core.portfolio import portfolio_overview
        portfolio = portfolio_overview(all_scans, repository.list_assets(tenant_id=tenant_id, limit=500), tenant_id)
        last_by_target = {}
        for s in sorted(all_scans, key=lambda x: str(x.started_at or "")):
            st = s.status.value if hasattr(s.status, "value") else str(s.status)
            if st != "completed" or s.score is None or (s.grade or "N/A") == "N/A":
                continue
            key = (s.asset_id or (s.target_url or "").lower(), s.scan_mode)
            if key in last_by_target:
                scan_changes[s.id] = round(float(s.score) - last_by_target[key], 1)
            last_by_target[key] = float(s.score)
    except Exception:
        logging.getLogger(__name__).warning("Portfolio overview unavailable", exc_info=True)

    return render_template("dashboard.html",
                           portfolio=portfolio, scan_changes=scan_changes,
                           scans=scans, total=total,
                           completed=completed, avg_score=avg_score, filters=filters,
                           monitoring=monitoring_data,
                           metrics=portfolio_metrics,
                           business_units=business_units,
                           selected_bu_id=selected_bu_id,
                           dq_issues=dq_issues,
                           active_tab=active_tab,
                           severity_counts=severity_counts,
                           top_categories=top_categories,
                           top_vulnerable_sites=top_vulnerable_sites,
                           grade_distribution=grade_distribution,
                           auth_posture=auth_posture,
                           scan_asset_ids=scan_asset_ids,
                           widget_catalog=widget_catalog_for_template(),
                           widget_defaults=default_enabled_ids())


@bp.route("/changelog")
@login_required
def changelog():
    return render_template("changelog.html")


@bp.route("/portfolio")
@login_required
def portfolio_dashboard():
    bu_id = request.args.get("business_unit_id")
    if bu_id:
        return redirect(url_for("dashboard", tab="portfolio", business_unit_id=bu_id))
    return redirect(url_for("dashboard", tab="portfolio"))


@bp.route("/portfolio/business-unit/<bu_id>")
@login_required
def business_unit_dashboard(bu_id):
    tenant_id = session.get("tenant_id", "default-tenant")
    bu = repository.get_business_unit(bu_id, tenant_id)
    if not bu:
        flash("Business Unit not found", "error")
        return redirect(url_for("portfolio_dashboard"))
    metrics = repository.get_portfolio_metrics(tenant_id, bu_id=bu_id)
    assets = repository.list_assets(tenant_id, filters={"business_unit_id": bu_id})
    return render_template("business_unit_detail.html", bu=bu, metrics=metrics, assets=assets)


@bp.route("/data-quality")
@login_required
def data_quality_dashboard():
    return redirect(url_for("assets", tab="quality"))


@bp.route("/reports/executive")
@login_required
def executive_report_view():
    tenant_id = session.get("tenant_id", "default-tenant")
    metrics = repository.get_portfolio_metrics(tenant_id)
    business_units = repository.list_business_units(tenant_id)
    dq_issues = repository.list_data_quality_issues(tenant_id, unresolved_only=True)
    return render_template("executive_report.html", metrics=metrics, business_units=business_units, dq_issues=dq_issues)


@bp.route("/reports/executive/export")
@login_required
def executive_report_export():
    """SWP-05: downloadable executive report (PDF preferred, HTML attachment fallback)."""
    tenant_id = session.get("tenant_id", "default-tenant")
    metrics = repository.get_portfolio_metrics(tenant_id)
    business_units = repository.list_business_units(tenant_id)
    # Counters come from the SQL aggregate above; only the top open findings are
    # loaded, already ordered by priority in the database.
    top_open, _ = repository.list_findings(
        tenant_id,
        filters={"exclude_statuses": CLOSED_STATUSES},
        page=1,
        page_size=EXECUTIVE_REPORT_TOP_FINDINGS,
        sort="priority",
        direction="desc",
    )
    fmt = (request.args.get("format") or "pdf").lower()

    if fmt == "html":
        from reports.generator import generate_executive_exposure_report
        html_body = generate_executive_exposure_report(tenant_id, top_open, summary=metrics)
        return Response(
            html_body,
            mimetype="text/html",
            headers={"Content-Disposition": f'attachment; filename="sentinelwp-executive-{tenant_id}.html"'},
        )

    # PDF via ReportLab (enriched: metrics + BU distribution + top exposures)
    try:
        from io import BytesIO
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import cm
        from reportlab.pdfgen import canvas

        def _pdf_ensure_space(c_obj, y_pos, needed, page_h):
            if y_pos < needed:
                c_obj.showPage()
                c_obj.setFont("Helvetica", 10)
                return page_h - 2 * cm
            return y_pos

        top_findings = top_open[:15]

        buf = BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        width, height = A4
        y = height - 2 * cm
        c.setFont("Helvetica-Bold", 16)
        c.drawString(2 * cm, y, "SentinelWP Executive Exposure Report")
        y -= 1 * cm
        c.setFont("Helvetica", 10)
        c.drawString(2 * cm, y, f"Workspace: {tenant_id}")
        y -= 0.6 * cm
        c.drawString(2 * cm, y, f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
        y -= 1.2 * cm
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2 * cm, y, "Portfolio Metrics")
        y -= 0.8 * cm
        c.setFont("Helvetica", 10)
        rows = [
            ("Assets", metrics.get("assets", 0)),
            ("Verified ownership", metrics.get("verified_assets", 0)),
            ("BU assignment coverage %", metrics.get("bu_assignment_coverage_pct", 0)),
            ("Open findings", metrics.get("open_findings", 0)),
            ("Open critical", metrics.get("open_critical", 0)),
            ("Open P1", metrics.get("open_p1", 0)),
            ("Open P2", metrics.get("open_p2", 0)),
            ("Active CISA KEV exposures", metrics.get("open_kev", 0)),
            ("SLA breaches", metrics.get("sla_breaches", 0)),
            ("Risk accepted", metrics.get("risk_accepted", 0)),
            ("Business units", len(business_units)),
        ]
        for label, value in rows:
            y = _pdf_ensure_space(c, y, 2.5 * cm, height)
            c.drawString(2.2 * cm, y, f"{label}: {value}")
            y -= 0.55 * cm

        y -= 0.4 * cm
        y = _pdf_ensure_space(c, y, 3.5 * cm, height)
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2 * cm, y, "Business Unit Distribution")
        y -= 0.7 * cm
        c.setFont("Helvetica", 10)
        if not business_units:
            c.drawString(2.2 * cm, y, "No Business Units defined.")
            y -= 0.55 * cm
        else:
            for bu in business_units[:25]:
                y = _pdf_ensure_space(c, y, 2.5 * cm, height)
                bu_metrics = repository.get_portfolio_metrics(tenant_id, bu_id=bu.id)
                line = (
                    f"{bu.name} ({bu.code}) — assets: {bu_metrics.get('assets', 0)}, "
                    f"open: {bu_metrics.get('open_findings', 0)}, "
                    f"P1: {bu_metrics.get('open_p1', 0)}, KEV: {bu_metrics.get('open_kev', 0)}"
                )
                c.drawString(2.2 * cm, y, line[:110])
                y -= 0.55 * cm

        y -= 0.4 * cm
        y = _pdf_ensure_space(c, y, 3.5 * cm, height)
        c.setFont("Helvetica-Bold", 12)
        c.drawString(2 * cm, y, "Top Active Exposures")
        y -= 0.7 * cm
        c.setFont("Helvetica", 9)
        if not top_findings:
            c.drawString(2.2 * cm, y, "No open exposures.")
            y -= 0.5 * cm
        else:
            for f in top_findings:
                y = _pdf_ensure_space(c, y, 2.5 * cm, height)
                title = str(getattr(f, "title", "Untitled") or "Untitled")[:70]
                band = str(getattr(f, "priority_band", "P3") or "P3")
                cve = str(getattr(f, "cve_id", "") or "")
                kev = "KEV" if getattr(f, "kev", False) else ""
                bits = [band, title]
                if cve:
                    bits.append(cve)
                if kev:
                    bits.append(kev)
                c.drawString(2.2 * cm, y, " | ".join(bits)[:115])
                y -= 0.48 * cm

        c.showPage()
        c.save()
        pdf_bytes = buf.getvalue()
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinelwp-executive-{tenant_id}.pdf"'},
        )
    except Exception as exc:
        logger.warning("Executive PDF export failed, falling back to HTML: %s", exc)
        return redirect(url_for("executive_report_export", format="html"))


@bp.route("/vuln-intel")
@login_required
def vuln_intel_dashboard():
    """Vulnerability Intelligence dashboard."""
    active_tab = request.args.get("tab", "overview")
    try:
        from core.vulnerability_intelligence.service import get_status, is_stale
        from core.vulnerability_intelligence.repository import get_dashboard_stats, query_vulnerabilities
        from core.vulnerability_intelligence.wordfence_client import _get_api_key as get_wf_key
        from core.vulnerability_intelligence.nvd_client import _get_nvd_api_key as get_nvd_key
        stats = get_dashboard_stats()
        status = get_status()
        stale = is_stale()
        wf_key = get_wf_key()
        nvd_key = get_nvd_key()
        # SWP-04: real tenant asset KEV matches (not catalog size).
        try:
            tenant_id = session.get("tenant_id", "default-tenant")
            _, kev_total = repository.list_findings(
                tenant_id, filters={"kev": True}, page=1, page_size=1
            )
            stats["asset_kev_matches"] = int(kev_total or 0)
        except Exception:
            stats["asset_kev_matches"] = 0
    except Exception:
        stats = {"total_records": 0, "critical_recent": 0, "core_count": 0,
                 "plugin_count": 0, "popular_plugin_vuln_count": 0, "kev_count": 0,
                 "asset_kev_matches": 0}
        status = None
        stale = False
        wf_key = ""
        nvd_key = ""

    outbox_pending = 0
    try:
        pending_events = repository.get_pending_outbox_events(limit=50)
        outbox_pending = len(pending_events)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    vulnerabilities = []
    total_vulns = 0
    if active_tab == "database":
        try:
            filters = {
                "cve_search": request.args.get("q", "").strip(),
                "software_type": request.args.get("software_type", ""),
                "kev_only": request.args.get("kev_only") == "on",
            }
            vulnerabilities, total_vulns = query_vulnerabilities(filters, page=1, per_page=50)
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)

    return render_template(
        "vuln_intel_dashboard.html",
        stats=stats,
        sync_state=status,
        is_stale=stale,
        # Secrets never go back to the browser: only whether a key is set and its last 4 characters.
        api_rows=_api_rows(),
        wf_key=_key_hint(wf_key),
        nvd_key=_key_hint(nvd_key),
        active_tab=active_tab,
        outbox_pending=outbox_pending,
        vulnerabilities=vulnerabilities,
        total_vulns=total_vulns,
    )


@bp.route("/vuln-intel/list")
@login_required
def vuln_intel_list():
    """Searchable vulnerability intelligence list with pagination."""
    page, _ = parse_page_args(request.args)
    per_page = 50
    filters = {
        "cve_search": request.args.get("q", "").strip(),
        "software_type": request.args.get("software_type", ""),
        "min_cvss": request.args.get("min_cvss", 0, type=float),
        "min_installs": request.args.get("min_installs", 0, type=int),
        "kev_only": request.args.get("kev_only") == "on",
    }
    try:
        from core.vulnerability_intelligence.repository import query_vulnerabilities
        vulnerabilities, total_count = query_vulnerabilities(filters, page, per_page)
    except Exception:
        vulnerabilities, total_count = [], 0
    total_pages = max(1, (total_count + per_page - 1) // per_page)
    return render_template("vuln_intel_list.html",
                           vulnerabilities=vulnerabilities, page=page,
                           total_pages=total_pages, total_count=total_count,
                           filters=filters)


@bp.route("/vuln-intel/sync", methods=["POST"])
@admin_required
def vuln_intel_sync():
    """Trigger on-demand sync of vulnerability intelligence."""
    try:
        from core.vulnerability_intelligence.service import sync_all
        import threading
        t = threading.Thread(target=sync_all, daemon=True)
        t.start()
        flash("Vulnerability intelligence synchronization started in the background.", "success")
    except Exception as e:
        flash(f"Sync failed to start: {str(e)[:200]}", "error")
    return redirect(url_for("vuln_intel_dashboard"))


def _api_rows() -> list:
    try:
        from core.vulnerability_intelligence.api_status import api_overview
        return api_overview()
    except Exception:
        logger.warning("API status unavailable", exc_info=True)
        return []


@bp.route("/vuln-intel/api-check", methods=["POST"])
@admin_required
def vuln_intel_api_check():
    """Check the NVD key now (one small request). Wordfence is checked on each feed download only."""
    from core.vulnerability_intelligence.nvd_client import _get_nvd_api_key, validate_nvd_key

    ok, message = validate_nvd_key(_get_nvd_api_key())
    flash(message, "success" if ok else "error" if ok is False else "warning")
    return redirect(url_for("vuln_intel_dashboard"))


def _key_hint(key: str) -> str:
    """'' when no key is set, otherwise '…' and the key's last 4 characters."""
    key = (key or "").strip()
    return f"…{key[-4:]}" if len(key) >= 8 else ("set" if key else "")


@bp.route("/vuln-intel/api-keys", methods=["POST"])
@admin_required
def vuln_intel_api_keys():
    """Save API keys for vulnerability intelligence feeds.

    A blank field keeps the stored key (the page never shows it); the "remove"
    checkbox clears it. A new NVD key is checked against NVD before it is saved.
    """
    from core.vulnerability_intelligence.api_keys import save_api_keys

    try:
        changes, messages = save_api_keys(request.form)
        for category, message in messages:
            flash(message, category)
        if changes:
            try:
                repository.log_audit_event(
                    tenant_id=session.get("tenant_id", "default-tenant"), actor_user_id=session.get("user_id", ""),
                    actor_username=session.get("username", ""), action="vuln_intel_api_keys_updated",
                    resource_type="threat_intel", resource_id="api_keys", metadata={"changes": changes})
            except Exception:
                logger.warning("Could not audit the API key change", exc_info=True)
            flash("; ".join(changes) + ".", "success")
        elif not messages:
            flash("No change: leave a field blank to keep the saved key.", "info")
    except Exception as e:
        flash(f"Failed to update API Keys: {str(e)[:200]}", "error")
    return redirect(url_for("vuln_intel_dashboard"))


@bp.route("/api/vuln-intel/status")
@login_required
def api_vuln_intel_status():
    """API endpoint for vulnerability intelligence sync status."""
    try:
        from core.vulnerability_intelligence.service import get_status
        return jsonify(get_status())
    except Exception:
        return jsonify({"enabled": False, "status": "unavailable"})
