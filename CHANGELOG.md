# Changelog

All notable changes to SentinelWP are documented in this file.

## [5.1.0] — 2026-12-09

### Added
- **Portfolio Technology Inventory (`Assets → Technologies`)**: Added a portfolio-wide component catalog (`app.py`, `templates/assets.html`, `core/technology_inventory.py`) aggregating WordPress core, plugins, and themes across all tenant assets with search, component-type filtering, Reset controls, cross-tab badge count, and drill-down to affected assets and per-asset technology detail (`/asset/<id>?tab=tech`).
- **Canonical Per-Asset Inventory Sync & Stale Pruning**: Added `sync_asset_technology_inventory()` across both async and Celery scan workers (`scanners/async_runner.py`, `core/tasks/scan_tasks.py`), enforcing one canonical row per `(tenant, asset, technology_type, name)` with retention-based stale component pruning (`TECH_INVENTORY_STALE_DAYS`, default 30 days in `config.py`).
- **Alembic Migration `010_technology_inventory_canonical`**: Collapses legacy duplicate `technology_observations` rows (retaining earliest `first_seen` and last known version) and enforces the unique index `uq_tech_obs_identity` on PostgreSQL and SQLite (`migrations/versions/010_technology_inventory_canonical.py`, `core/db/models.py`, `core/repository.py`).
- **Expanded Finding Title Catalog**: Expanded `data/vulnerability_finding_titles.json` to 92 comprehensive vulnerability title templates across all scanners exposed via `/api/v1/finding-titles`.
- **Root App Favicon (`/favicon.ico`)**: Added `/favicon.ico` route serving the SentinelWP SVG shield emblem (`app.py`, `templates/base.html`) to eliminate browser 404 logs.

### Fixed
- **Version Preservation & Confidence Merge**: Prevented subsequent passive or WAF-limited rescans from overwriting a confirmed component version with `NULL`; unified plugin and theme detection merge (`core/wordpress_version.py`, `core/technology_inventory.py`) so versionless detections (`confidence=none`) never discard a detected version.
- **PostgreSQL ↔ SQLite Persistence Parity**: Added `with_for_update()` locking, savepoint-protected concurrent-insert handling, `eol_status` updates, `prune_technology_observations()`, and `AssetModel`/`AssetRepository` posture column parity (`wp_version`, `detected_plugins`, `detected_themes`) in `core/db/adapter.py`, `core/db/models.py`, and `core/db/repositories/asset_repo.py`.
- **UI, CSP & Dashboard Chart Polish**:
  - Replaced inline `onclick` URL interpolation on technology catalog rows with accessible anchor links (`<a>`), improved asset count badge contrast (`badge-low`), distinguished filtered vs. empty-inventory states, and fixed duplicate `+` on the `Add New Asset` button (`templates/assets.html`).
  - Allowed `https://fonts.googleapis.com` and `https://fonts.gstatic.com` in `Content-Security-Policy` to eliminate console CSP errors (`app.py`).
  - Replaced the invisible 1×1 PNG asset favicon fallback with a theme-friendly globe SVG (`core/favicon_proxy.py`, `templates/dashboard.html`).
  - Converted *Top Risk Categories* to a horizontal bar chart (`indexAxis: 'y'`) with clean y-axis truncation and Dark/Light theme parity (`templates/dashboard.html`).
  - Replaced silent exception swallowing with structured error logging in `app.py` and `scanners/async_runner.py`.
- **Scanner HTTP 4xx/5xx Response Truthiness Fix**: Replaced `if not resp:` / `bool(resp)` checks with explicit `resp is None` checks across `scanners/plugin_scanner.py`, `scanners/waf_scanner.py`, `scanners/exposure_scanner.py`, `scanners/enumeration_scanner.py`, `scanners/headers_scanner.py`, and `scanners/rest_api_scanner.py` — fixing silent drops of real `requests.Response` objects with HTTP `401`/`403`/`405`/`501` status codes (e.g. active 403 plugin directory probes, global 403 canary check, active WAF blocking detection, and XML-RPC 405). Added real-`requests.Response` regression tests in `tests/test_response_truthiness_regression.py`.
- **Test Suite Coverage**: Expanded `tests/test_technology_inventory.py` to 18 tests covering sync, version preservation, pruning, deduplication, Flask routes, `/favicon.ico`, and CSP; fixed `pytest.skip` usage in `tests/test_sprint11_migration_and_dr.py`.

## [5.0.0] — 2026-11-03

### Added
- **Composable Dashboard Widgets (v5 Horizon)**: Posture Overview widgets are catalog-driven (`core/dashboard_widgets.py`) with a **Customize Widgets** panel. Defaults preserve KPI strip, severity donut, top-risk assets, categories, monitoring health, and recent scans; optional widgets ship ready to enable (SLA/KEV spotlight, grade mix, portfolio coverage, authorization posture).
- **Mobile-first widget layout**: Responsive KPI/analytics/monitoring grids collapse cleanly on tablet and phone viewports.
- **Asset Favicons**: Tenant-safe favicon proxy (`/asset/<id>/favicon`) with CDN resolution + SSRF-gated origin fallback and disk cache (`core/favicon_proxy.py`). Favicons appear on Highest Risk Assets and Recent Scans.
- **Theme-aware analytics**: Dashboard chart chrome follows Dark/Light theme tokens (no hard-coded dark panels).

### Changed
- Official release version aligned to **5.0.0** (`core/version.py`, update checker, UI changelog).
- Highest Risk Assets widget presents favicon + score bars with a compact supporting chart.

## [4.2.0] — 2026-11-03

### Added
- **Real-Time Dashboard Analytics (Chart.js)**: Integrated interactive visual widgets including a Donut chart for active exposure distribution, a ranked horizontal bar chart for top vulnerable assets by risk score, and a bar chart for common risk categories (`templates/dashboard.html`, `app.py`).
- **Enterprise Brand Identity**: Replaced generic AI-style logo with clean, precision-crafted geometric Sentinel shield emblem across sidebar navigation and login portal (`templates/base.html`, `templates/login.html`).
- **Database & Maintenance Governance**: Added dedicated Settings tab for database management including one-click SQLite snapshot export, validated import/restore with header verification, retention purging, and confirmation-gated reset (`templates/settings.html`, `app.py`, `core/repository.py`).
- **REST API Scans v1**: Added endpoints `POST /api/v1/scans` (scoped to `scans:run`, supports passive and authorized safe-active scans with optional synchronous polling `wait=true`) and `GET /api/v1/scans/<id>` returning scan status, metrics, findings, and discovered usernames (`app.py`).
- **Finding Titles Catalog**: Added catalog ingestion in `core/finding_catalog.py` backed by `data/vulnerability_finding_titles.json` (~86 vulnerability title templates for translation and downstream integrations) exposed via `GET /api/v1/finding-titles` (`app.py`).
- **False-Positive & Detection Hardening Suite**: Added comprehensive test coverage in `tests/test_audit_fp_remediation.py` covering 11 false-positive vectors.

### Fixed
- **WordPress Detection (FP Vector 1)**: Elevated WordPress detection threshold to 0.25 and required attribute-context matching (`src=`, `href=`, `content=`) for `/wp-content/` references to avoid false positives on plain text prose (`scanners/wp_detector.py`).
- **Active Plugin Canary Probe (FP Vector 2)**: Added randomized canary baseline probe on 403 responses to prevent false plugin flooding under global WAF/web server block rules (`scanners/plugin_scanner.py`).
- **Default Themes Probing (FP Vector 3)**: Added requirement for `Theme Name:` or `Theme URI:` headers and soft-404 verification to prevent phantom default theme findings on catch-all 200 / SPA servers (`scanners/theme_scanner.py`).
- **Installation & Cron Exposure (FP Vector 4)**: Added soft-404 checks and form token validation to `install.php` and `wp-cron.php` probes (`scanners/exposure_scanner.py`).
- **User Enumeration (FP Vector 5 & Surface Restoration)**: Filtered out generic CSS layout classes (`author-bio`, `author-box`, `author-card`) while restoring cleartext usernames to finding descriptions and `raw_data.usernames` for actionable attack surface monitoring (`scanners/enumeration_scanner.py`).
- **Core Security Scanner Parity (FP Vector 6)**: Reused orchestrator-resolved WordPress version to prevent missing checks when generator meta tags are removed (`scanners/core_security_scanner.py`).
- **Database Export Validation (FP Vector 7)**: Replaced HEAD-only probing with partial byte range fetches validating magic bytes (`-- MySQL dump`, `PK\x03\x04`, `\x1f\x8b`) (`scanners/db_export_scanner.py`).
- **WAF Contradiction Resolution (FP Vector 8)**: Re-ordered active and passive WAF probes to suppress "No WAF Detected" when active blocking is confirmed (`scanners/waf_scanner.py`).
- **PHP Error Detection & Modern Headers (FP Vector 9)**: Refined PHP error regex patterns to require execution context and suppressed obsolete `X-XSS-Protection` warnings when `Content-Security-Policy` is active (`scanners/headers_scanner.py`).
- **Cookie Security Differentiation (FP Vector 10)**: Differentiated session cookies (high/medium risk without HttpOnly) from functional and client-side UI/consent cookies (`scanners/cookie_scanner.py`).
- **Vulnerability Intelligence Saturation (FP Vector 11)**: Consolidated `version_unknown` CVE floods into a single LOW severity advisory finding with bounded confidence to prevent artificial risk score saturation to Grade F (`core/scan_pipeline.py`).

## [4.1.1] — 2026-10-30

### Fixed
- **SWP-01 & SWP-02 (Finding detail & Triage)**: Fixed Jinja2 template comparison syntax (`is not none`) preventing HTTP 500 errors when opening finding details or initiating triage (`templates/finding_detail.html`, `templates/sla.html`).
- **SWP-03 (Critical Findings drill-down)**: Synchronized continuous monitoring health counter with findings list tab to filter by `severity=critical` (`app.py`).
- **SWP-04 (CISA KEV Matches)**: Updated threat intel dashboard label to "CISA KEV Catalog Entries" and added real-time tenant asset match counter (`templates/vuln_intel_dashboard.html`, `app.py`).
- **SWP-05 (Executive report export)**: Added direct PDF export endpoint (`/reports/executive/export?format=pdf`) using ReportLab with Portfolio Metrics, Business Unit Distribution, and Top Active Exposures; preserved HTML download fallback (`app.py`, `templates/dashboard.html`).
- **SWP-06 (Executive summary metrics)**: Changed findings query join to `LEFT JOIN` in `core/repository.py` to ensure findings without asset IDs are included in portfolio metrics.
- **SWP-07 (Safe Active scan authorization)**: Supported both `auto_authorize` and `authorization_confirmed` parameters at scan submission, automatically creating a 90-day authorization window (`app.py`).
- **SWP-08 (Recurring schedule authorization guardrail)**: Enforced scan authorization checks on recurring schedule creation for Safe Active / Full profiles, failing closed unless authorized (`app.py`).
- **SWP-09 & Asset 360 (Live authorization status)**: Dynamically computed and synchronized `authorization_status` (`authorized`, `expired`, `unauthorized`) based on active windows in both Asset Inventory and Asset 360 profile (`app.py`, `templates/assets.html`, `templates/asset_detail.html`).
- **SWP-10 & Business Units (BU management & asset assignment)**: Added UI forms to create, edit, and safely delete Business Units (with guard against deleting BUs with assigned assets), plus Business Unit selector on asset registration/edit forms (`app.py`, `templates/assets.html`, `templates/asset_form.html`).
- **SWP-11 (Audit log navigation)**: Added return navigation button to Administration from the full Security Audit Trail (`templates/audit.html`).
- **SWP-12 & Admin Queue (Account access & password reset)**: Added `/forgot-password` and `/request-access` audit workflows with an administrative management queue in Settings with "Mark Handled" action (`app.py`, `templates/login.html`, `templates/settings.html`).
- **SWP-13 (SSO conditional rendering)**: Hid the Enterprise SSO / OIDC button on the login screen when OIDC is unconfigured (`app.py`, `templates/login.html`).
- **SWP-14 (Brand identity)**: Integrated SentinelWP SVG shield logo on login page and sidebar header (`templates/login.html`, `templates/base.html`).

### Added
- **Enterprise detection integrity & webshell heuristics**: Added PHP artifact signatures, soft-404 verification, and validation script (`scanners/php_artifact_scanner.py`, `scripts/enterprise_detection_validation.py`).
- **Regression test suite**: Added comprehensive test suite `tests/test_swp_functional_fixes.py` protecting against regressions on all audit findings.

## [4.1.0] — 2026-10-11

### Added
- Enterprise Docker production stack (`Dockerfile.prod`, `docker-compose.prod.yml`, Nginx TLS gateway).
- PostgreSQL 16 operational persistence with Alembic migrations through `009_sprint11_schema_parity`.
- Celery distributed scan workers, maintenance/intel queues, and autonomous Beat scheduling.
- Multi-tenant login with optional organization slug disambiguation.
- Submission-time SSRF preflight (`core/scan_submission.py`) before ScanJob enqueue.
- Structured Celery worker outcomes (`[scan_task_outcome]`) and `TARGET_BLOCKED` error code.
- Production dependency lockfile `requirements-prod.txt` and `scripts/validate_prod_env.sh`.
- Disaster recovery scripts and Sprint 11 validation compose (`docker-compose.sprint11-validation.yml`).

### Security
- Session RBAC uses canonical `session["role"]` (`get_session_role`).
- Atomic scan job claiming (`try_claim_scan_job_for_execution`) with stale worker reclaim.
- Production strict DNS (`WSA_STRICT_DNS`) and HTTP response size limits in scanners.
- Fail-closed scan target validation at web/API submission and mandatory worker enforcement.

### Changed
- Official release version aligned to **4.1.0** across runtime, health API, UI, and reports.
- Enterprise packaging consolidates Sprints 8–11 pilot, Postgres HA, and remediation gates.

### Migration
- **Required for enterprise Postgres:** run `scripts/run_migrations.py --confirm` before web/workers start.
- Supported upgrade path: SQLite/dev → Postgres with Alembic chain `001` … `009_sprint11_schema_parity`.
- Review `docs/UPGRADE_ROLLBACK.md` before production cutover.

### Known limitations
- Celery delivery is at-least-once; duplicate messages rely on DB claim idempotency.
- Submission-time SSRF checks do not eliminate DNS rebinding (TOCTOU); worker checks remain mandatory.
- GitHub `main` at v4.0.0 shares **no common Git history** with this enterprise line; integrate via documented PR strategy, not blind merge.

## Prior releases

Historical version notes for v3.x remain in `templates/changelog.html` and `docs/audit/` sprint reports.
