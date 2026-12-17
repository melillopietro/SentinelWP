# Changelog

All notable changes to SentinelWP are documented in this file.

## [6.0.0] — 2026-12-17 — "Aegis"
SentinelWP 6.0.0 turns the WordPress scanner into a web and multi-CMS security assessment platform: WordPress in depth, plus Joomla, Magento, Drupal, PrestaShop, Ghost and Shopify, with technology stack fingerprinting and core and extension CVEs from NVD. Every scan now says how much of the site it actually saw, and a grade is given only when the checks behind it ran.

**Highlights**
- Multi-CMS detection and enumeration (Joomla, Magento, Drupal, PrestaShop, Ghost, Shopify), technology stack in the scan page and every report, core and extension CVEs from NVD, shops with a WordPress blog in a sub-directory.
- Honest coverage: unreachable, partial, not graded and bot-protection challenge scans never get a false "A+" and never overwrite the asset's posture.
- Security hardening: login backdoor removed, OIDC validation, sessions revalidated, CSRF on cookie-authenticated API writes, strict CSP without `'unsafe-inline'`, `X-Frame-Options: DENY`, production refuses to start without PostgreSQL, Celery and a broker.
- First-party frontend (static assets, Chart.js vendored), `app.py` split into Flask blueprints under `routes/`, SQLite/PostgreSQL parity, real Jira and ServiceNow ticketing.

**Upgrading from 5.1.0**
- Run the migrations (`011_integration_encrypted_credentials`, `012_legacy_simulated_tickets`, `013_scan_technologies`): `scripts/run_migrations.py` on PostgreSQL; SQLite updates itself at start-up.
- With `ENVIRONMENT=production` the web process now refuses to start on SQLite, without `SCAN_EXECUTION_BACKEND=celery` or without `CELERY_BROKER_URL` / `REDIS_URL`.
- New defaults: `WSA_PROBE_DELAY_MS` 500 ms (active scans take about 100 s), `VULN_INTEL_STALE_AFTER_HOURS` 24 h, scanner timeouts 5 s connect / 10 s read.
- Docker images are tagged `sentinelwp:6.0.0` (`SENTINELWP_VERSION` overrides the tag).

### Security and authentication hardening

#### Security

- Removed a hard-coded login backdoor for the `admin` user (`core/auth/login.py`).
- Whole-database export/import and tenant offboarding restricted to platform admins (`WSA_PLATFORM_TENANT_ID`); weak/missing `WSA_SECRET_KEY` outside production now uses a persisted random per-install key.
- OIDC: full ID-token claim validation, single-use state/nonce, HTTPS token endpoint, issuer+subject identity, tenant mapping only to existing active tenants.
- Sessions revalidated against the database on every request (disabled/deleted users and password changes end sessions); constant-time hash comparison.
- Viewer API keys/sessions can no longer write; risk acceptance only through its workflow; access requests routed per tenant.
- Connect-time IP validation for every scanner connection (DNS rebinding), streamed 10 MiB response cap, TLS verification for third-party feeds.
- Excel import scoped to the importing tenant (could attach findings to another tenant's scan); operational reset no longer erases the audit log.
- Logout is a CSRF-protected POST; `/metrics` restricted (token or loopback/private networks).

#### Frame header and Celery routing

- `X-Frame-Options` is now `DENY`, in the app and in the Nginx gateway, matching the CSP's `frame-ancestors 'none'` (it said `SAMEORIGIN`). Security docs updated.
- Celery tasks no longer declare `queue=` in their decorator (deprecated, to be removed in Celery 6, and the source of 7 warnings in every test run): `task_routes` already sends each of the 13 tasks to its queue (`scan`, `intel`, `maintenance`). A test checks the route of every task.

### Multi-CMS and technology stack detection

#### Technology identification

- Every scan now identifies what the site runs on, WordPress or not, from the homepage the other checks already fetched (no extra request). It recognises the platform (Joomla, Drupal, Magento 1 and 2, PrestaShop, Shopify, WooCommerce, OpenCart, Odoo, TYPO3, Ghost, HubSpot, Wix, Squarespace, Webflow, Jimdo), the language (PHP, ASP.NET, Java), the web server (Apache, nginx, OpenResty, LiteSpeed, IIS), the CDN (Cloudflare, Fastly, CloudFront, Akamai) and Next.js or Nuxt. A technology needs strong evidence (a path or global only that product uses, a generator tag, a product header); a bare substring is not enough.
- One INFO finding lists the technologies with their evidence; the list is stored on the scan (`scans.technologies`, migration 013). Scan history, the dashboard, the asset page and the portfolio show the platform ("Joomla 3.x", "Magento 1.x") where they used to say "Not WordPress". On the scan page, a site that is not WordPress gets a platform card instead of the WordPress core card, and the inventory lists language, server and CDN with their support status.
- A platform branch past its end of life gets a finding "End-of-Life Software": MEDIUM, HIGH once it has had no security fixes for more than three years (Magento 1, Joomla 3, Drupal 7 and 8, TYPO3 11 and older, PrestaShop 1.6). PHP is left to the existing header check, so it is not counted twice.
- Checked on two real sites: a Magento 1 shop behind Cloudflare (end of life since June 2020, HIGH) and a Joomla 3 site on PHP 5.6.40 and Apache.

#### Joomla and Magento

- **Core CVEs from NVD.** The vulnerability sync downloads every Joomla and Magento CVE from NVD by CPE product (`virtualMatchString`) and stores them as core records (`slug` joomla / magento, source `nvd`): 335 Joomla and 446 Magento records with matchable ranges on the first run. A scan matches an exact version locally, with the WordPress engine. Ranges come from the vulnerable `cpeMatch` entries (start/end bounds or an exact CPE version, Adobe patch releases as `2.4.6-p3`); a CVE that names every version is skipped. Two NVD data problems are handled: Magento Commerce/Enterprise entries are dropped (Enterprise 1.14.x next to Community 1.9.x made 1.9.4.5 match 218 CVEs instead of 2), and a Magento range with no lower bound starts at its major release (a "< 2.0.10" range no longer matches Magento 1). The NVD step is failure-isolated in `sync_all`.
- **PlatformProbeScanner** (safe-active, Joomla and Magento sites only): exact version (Joomla core or language manifest, Magento 1 release notes; Magento 2 and Magento 1 Enterprise versions are reported but not CVE-matched), and critical exposures confirmed by content, not by HTTP 200: Joomla CVE-2023-23752 configuration leak (probed only when the version may be 4.0.0–4.2.7), `configuration.php` backups, Magento `app/etc/local.xml` and `env.php` backups, `/downloader/`, admin logins. A leak finding lists the exposed keys and never stores the values. A CVE proven by an exposure is not reported a second time by the version match.
- The detected exact version replaces the homepage guess ("3.x") in the scan's technology list.

#### Drupal, PrestaShop, Ghost and Shopify; extension CVEs; technology stack

- **NVD**: core CVEs of Drupal (274), PrestaShop (90) and Ghost (29) next to Joomla and Magento. `ghost:ghost` also names a WordPress plugin, so only the Node.js entries are kept; a Drupal range with no lower bound starts at its major release (Drupal 7 and 8+ are separate code bases).
- **Extension CVEs from NVD**: Joomla extensions (974 records: CPE `target_sw` joomla!, plus the component CVEs NVD never analysed, kept under their `com_` name without a range), Drupal modules (562), PrestaShop modules (193) and Magento modules (10), type `extension`. A detected extension is looked up by its name and its product name; a known version is matched on the range, an unknown one gets one LOW "Potential Exposure"; an unanalysed CVE is ignored once the version is known. The vulnerability findings, the inventory, the scan page and the three reports show them per extension.
- **Passive fingerprints** from the methodology: Drupal `X-Generator` (with the major version) and the `Expires: Sun, 19 Nov 1978` header, `misc/drupal.js`; Ghost `X-Ghost-Cache-Status`, `/public/cards.min.js`, `/assets/built/`; Shopify `X-ShardId`, `X-Sorting-Hat-PodId`, `Powered-By`, `_shopify_*` cookies; Magento `X-Magento-Vary` / `X-Magento-Cache-Debug`, `mage-cache-sessid`; Joomla `X-Content-Encoded-By`.
- **Extensions in passive scans**: the homepage's extensions are listed by the technology check itself, with no extra request; safe-active adds their versions.
- **Safe-active probes**: Drupal (CHANGELOG version, module `.info.yml` / `.info` versions, JSON:API and `/user/N` user enumeration, installer), PrestaShop (CHANGELOG version, module `config.xml` versions, `/install/`, configuration backups, back office on common paths), Ghost (`/ghost/api/admin/site/` version, author sitemap, admin login), Shopify (theme, `asyncLoad()` apps, `/products.json`), Magento `requirejs-config.js` modules and `/rest/default/schema`, Joomla `README.txt` version. Eight new catalog entries (124).
- **Technology stack**: "What we verified" (scan page, HTML, PDF, Excel) now opens with the stack (platform with its support status and CVE count, then language, server, CDN) instead of a WordPress row. A report on another platform is titled "Website Security Assessment"; section 5 is "Technology stack and software inventory"; the cover names the platform and its extensions; the fallback mitigation no longer refers to WordPress.

#### Enumeration methodology (WordPress, Joomla, Magento)

- **WordPress users**: when `/wp-json/wp/v2/users` and `?rest_route=` are blocked, the scan tries the routes a WAF rule usually misses: `index.php?rest_route=`, `/wp/v2/Users` (letter case), `/wp/v2/users/1` and post authors via `?_embed` ("REST API User Enumeration Bypass", MEDIUM). The users sitemaps (core `wp-sitemap-users-1.xml`, Yoast / Rank Math `author-sitemap.xml`) are read ("Sitemap User Enumeration", MEDIUM). When `?author=1` is blocked (403, 406, 429, 501, 503), the author scan uses `/index.php?author=N` or an extra parameter, and says so; a network error does not count as a block. The password-reset form is not used, because it emails real users.
- **WordPress leftovers**: `setup-config.php` running its wizard on a site without `wp-config.php` (CRITICAL), `upgrade.php` asking for a database update (MEDIUM), TimThumb in the active theme (HIGH up to 2.8.13 with CVE-2011-4106, LOW when fixed). TimThumb is recognised by its own error page, not by the word "timthumb" in a page. Its usual 400 answer was discarded because a 4xx `requests` response is falsy; fixed.
- **Joomla** (safe-active): third-party components, modules, plugins and template named by the homepage, with the version from their XML manifest (core extensions left out); the user list of the CVE-2023-23752 API (HIGH, usernames only, emails not stored); open registration (LOW); a leftover `/installation/` or Akeeba `kickstart.php` (CRITICAL); directory listing of extension, cache, log and tmp folders (MEDIUM, HIGH for logs, tmp and cache).
- **Magento** (safe-active): exact Magento 2 version from `composer.lock`, `composer.json` or `vendor/composer/installed.json`, so the NVD match now works on Magento 2 as well; the `/setup/` tool (MEDIUM; "Magento Installer Exposed", CRITICAL, when the store is not installed); `var/log` files (HIGH, never copied); directory listing of `var/`, `media/` and `app/etc/` (HIGH for backups, exports, configuration and paid downloads); Web API anonymous access (MEDIUM); GraphQL introspection (LOW); third-party modules and themes from the static paths.
- Every new check needs proof in the page content, so a site that answers every URL with its homepage gets no finding. Ten new catalog entries (116 in all).
- **Fully integrated**: extensions and the platform's CVEs appear in the scan page inventory, in the HTML and PDF inventory ("Platform and technologies"), and in the Excel *Software* sheet. The executive summary of the three reports names the platform ("Not WordPress (Joomla 3.10.12)") instead of "Not WordPress" and an empty WordPress table. The action plan files end-of-life software, TimThumb and pending database updates under P3 "Update software".

#### Threat intelligence API keys

- **API status** on the Threat Intel page, one card per API: key valid or rejected, quota used up, limit and remaining requests, requests today, last feed download and next allowed attempt. NVD is counted locally in a rolling 30-second window (50 requests with a key, 5 without; NVD sends no quota headers) and every NVD request now waits for a free slot instead of a fixed pause. Wordfence is checked by the feed downloads themselves, since a separate test request would use its small download quota. A "Check NVD key now" button checks the NVD key on demand.
- **Setup wizard step 2**: after the first administrator is created, an optional step asks for the Wordfence and NVD keys (Skip for now is allowed). It uses the same save logic as the Threat Intel page.
- Saved keys are no longer written into the page: the fields show only the last four characters as a hint. A blank field keeps the stored key (saving the form with an empty field used to erase the key). A checkbox removes a key. Pasted keys are stripped of spaces and line breaks. A new NVD key is checked with NVD before it is saved, and a rejected key is not stored. Every key change is written to the audit log.
- Wordfence answers 429 when the download quota is used up. That answer is no longer retried three times. The sync now waits 1, 2, 4, 8 and then 24 hours, or Retry-After when it is sent, and records the state "rate limited" instead of "error". The scheduler no longer retries a failed sync every minute: it waits for the sync interval or the Wordfence back-off.
- Wordfence advisories without a CVE were titled "Unknown CVE". They are now named after their Wordfence title, which is also added to the description of findings that have a CVE.
- Feeds are refreshed daily: `VULN_INTEL_STALE_AFTER_HOURS` now defaults to 24 hours instead of 0.5. Every 30-minute check used to download the whole Wordfence feed again (about 8 minutes of import, using its 1-download quota). The Celery beat task now applies the same rule (`only_if_stale`) instead of downloading at every interval.
- A scan requested as `safe_active`, the spelling the authorizations use, was silently run as a passive scan. Both spellings are now accepted, and an unknown mode is logged.

### Unified scan engine and resilience

#### Bot-protection challenge pages

- A passive scan of a site behind BitNinja reported WordPress 2.5 with 273 CVEs, grade E and coverage "complete". The homepage was BitNinja's CAPTCHA page (HTTP 403), which carries decoy `WordPress 2.5` and `Joomla! 1.5` generator tags. Challenge pages from BitNinja, Cloudflare, Sucuri, Imperva and DDoS-Guard, and generic CAPTCHA pages, are now recognised (`scanners/scan_context.challenge_vendor`; an error status is required, and WordPress security plugins' block pages are not challenges). When the homepage is one:
  - the WordPress, theme and core detectors leave the page alone;
  - the WAF finding names the vendor ("WAF Detected: BitNinja");
  - the scan is partial and not graded ("Scan Partially Completed: Bot-Protection Challenge Instead of the Site"), WordPress is "Unknown" and the stack is "unknown (the site answered with a bot-protection challenge page)";
  - nothing is marked fixed and the asset's posture and inventory are kept, as for an unreachable target;
  - the scan page, reports and CSV say so instead of "No HTTP response" or "Not WordPress".

#### Scan resilience (WAF / firewall drops, rate limiting)

- A `safe-active` scan of a site behind a firewall that silently drops the scanner after its first probes stayed running for 30–60 minutes (every request waited the full 15 s timeout). Now:
  - **Circuit breaker** shared by the scanners of a scan (`scanners/scan_context.py`): consecutive network failures to the target (connect/read timeouts, refused or reset connections, body read timeouts, TLS handshake timeouts) are counted across scanners and reset by any HTTP answer; at `WSA_SCAN_MAX_CONSECUTIVE_TIMEOUTS` (default 5) further requests to the target return `None` at once and the engine skips the scanners that need the target (`REQUIRES_TARGET`; DNS and WHOIS still run). Third-party requests (DNS-over-HTTPS) are not counted.
  - **Rate limiting**: a 429 delays the next request by its `Retry-After` (capped at `WSA_RETRY_AFTER_CAP_SECONDS`, 3 s); `WSA_SCAN_MAX_CONSECUTIVE_RATE_LIMITS` (5) consecutive 429s open the breaker. 403 is deliberately not treated as rate limiting: plugin detection relies on it.
  - **Timeouts** `(WSA_CONNECT_TIMEOUT, WSA_READ_TIMEOUT)` = (5 s, 10 s) instead of a single 15 s; `WSA_REQUEST_TIMEOUT` alone still sets both.
  - **Scan time limit** `WSA_SCAN_MAX_DURATION_SECONDS` (default 180 s passive, 300 s safe-active) for the sync, local async and Celery runners alike: remaining scanners are skipped and requests from running ones return at once.
  - In both cases the scan completes (never left `RUNNING`) with the findings collected so far, an INFO `configuration` finding (*Target Unreachable or Rate-Limited During Scan* or *Scan Partially Completed: Time Limit Reached*, with where the target stopped answering and the scanners not run) and a *Partial scan* note on the scan.
  - **Politeness**: active scans space requests to the target by `WSA_PROBE_DELAY_MS` (75 ms, shared across scanner threads; 0 in tests); each scanner may send at most `WSA_SCANNER_MAX_REQUESTS` (300) requests to the target.
- `ThemeScanner` no longer sends a HEAD (and then a third GET) for a `style.css` whose GET already failed or answered without a theme header. The other scanners were checked: none repeats a request after a network failure.
- Scanner sessions that skip TLS verification no longer emit one `InsecureRequestWarning` per request; a single warning is logged per process. Other HTTP clients keep the urllib3 warning.
- Checked against a local server that stops answering after 12 requests: a safe-active scan ends in 10.6 s (5 × 2 s read timeout in the test) instead of waiting out every probe; a healthy target still gets the full scan (196 requests, 14.6 s with 75 ms pacing).

#### Scan coverage: no "false green" on unreachable targets

- A scan of a target that never answered over HTTP (only WHOIS/DNS ran) completed with `score=8.7`, `grade=A+`, `Not WordPress`, overwrote the asset's posture and could verify-close findings awaiting verification. Coverage is now tracked per scan (`core/scan_coverage.py`): `ScanContext` counts real HTTP answers (`http_responses_received`, 429 and TLS handshakes excluded) and which scanners completed, were cut short or skipped; the INFO resilience finding carries it (`coverage`, `completed_scanners`, `interrupted_scanners`, `skipped_scanners`).
  - **Unreachable** (no HTTP answer, network failures or breaker): `score=None`, `grade="N/A"`, `wp_version="Unknown"`; the asset keeps `risk_score`, WordPress tags/version and technology inventory (only `last_scan_*` moves); no finding is verified/closed; no differential; an unreachable scan is never used as a differential baseline, and triaging its findings does not rescore it back to A+. Also detected when too few failures happened to open the breaker.
  - **Partial** (answers, then breaker or deadline): score/grade on the collected findings; `VERIFICATION_PENDING` findings are verified only if their scanner (`raw_data.source_scanner`, recorded on new findings and back-filled on re-observation) completed; technology inventory not pruned; differential marks the others `UNKNOWN` instead of `RESOLVED`. Same rule in the SQLite and PostgreSQL `process_scan_findings` (`resolution_scope`).
  - UI: warning banner on the scan page (unreachable / rate-limited / time limit, scanners not run); neutral dashed `N/A` badge (`grade_badge` filter) in scan history, dashboard and asset scans instead of the red one; "Unknown" WordPress status. Reports: "Assessment incomplete — target unreachable" summary, N/A score not painted green. API: `coverage` field on completed scans.
- Tests no longer write to the working database: `tests/conftest.py` points `WSA_DATABASE_PATH` at a per-session temporary file (override with `SENTINELWP_TEST_DATABASE_PATH`) before `config` is imported.

#### Scan accuracy (checked against curl / openssl / dig on live sites)

- **WordPress version from a hash**: `?ver=0c838873…` (cache-busting hash) was read as WordPress version "0" (*WordPress Version Exposed: 0*). A version now needs at least one dot and must end there; bare numbers are ignored. Core `/wp-includes/` assets count as a detection signal even when their versions are hashed, and a hidden version is described as such.
- **TLS 1.0 / 1.1 were never detected**: with OpenSSL 3+/4 the client itself refused to offer them at the default security level (`NO_PROTOCOLS_AVAILABLE`), so every server looked safe. The legacy probes now lower the client security level, tell a server refusal from a client limitation ("not tested"), and a new INFO *TLS Configuration Summary* reports negotiated protocol, cipher, certificate issuer/expiry and the legacy-protocol results.
- **Severities**: a `Server` header without a version is INFO with an exact description (a versioned banner is reported once, as *Server Banner Reveals Version Details*); *No WAF Detected* is INFO in passive scans (absence of signatures) and LOW otherwise, not MEDIUM; SPF/DMARC findings are `email_security`, not `encryption`; the X-XSS-Protection advice follows OWASP (`0` plus CSP).
- **Stale findings**: a finding observed again kept the first observation's description, severity and evidence, so the list could contradict the score computed from the new scan. Re-observation now refreshes scanner-owned fields (`core/finding_refresh.py`, SQLite and PostgreSQL) and recomputes the priority; status, history, SLA and assignment are unchanged. Coverage (resilience) findings therefore always describe the latest scan.
- Tests run on a throw-away database whose schema is created at session start.

### Scoring, findings and reporting

#### False positives leave the counts

- Findings marked as false positives were already left out of the score and the action plan, but still counted in the severity figures. A scan whose 268 decoy CVEs had been dismissed still showed "6 critical, 64 high" on its page, in the PDF, HTML and Excel reports, in the per-category table and in the portfolio cards. They are now left out everywhere (`core.presentation.severity_counts`, `category_table`, `core.portfolio`), as the dashboard already did.

#### Scan page and reports redesign

- One presentation layer (`core/presentation.py`) shared by the scan page and the HTML, PDF and Excel reports, so they agree on what needs fixing. It provides readable category labels ("Email security", "Known vulnerabilities" instead of `email_security`, `vulnerability_intelligence`), the split between *findings to fix* (critical to low) and *observations* (info: detected technologies, passed checks, scan notes), the severity bar, the scan duration and the WordPress, TLS and domain facts.
- Action plan built from the findings present: *Fix now* (critical or CISA KEV, 48 h), *Fix this week* (high, 7 days), *Update software* (14 days) and *Harden the configuration* (30 days). Missing security headers fold into one line. It replaces the fixed three-phase text that every report printed whatever the findings.
- Domain expiry parsed from WHOIS and flagged when it falls within 30 days; certificate expiry taken from the TLS summary.
- Scan page: a header with the mode, coverage, duration and export buttons; cards for grade and score, findings by severity and verified facts; the action plan; a *Findings to fix* table with confidence bars; observations as a compact table; risk-by-category bars. It works in the dark and light themes and on mobile (secondary columns hidden).
- HTML report: light, print-friendly layout with the same sections, a working search box (it filtered on an attribute that was never set) and severity tabs over the findings to fix only.
- PDF report: scan metadata (date, mode, coverage, duration), partial or unreachable notice, a grade/score/facts summary, the tailored action plan, findings to fix, a compact observations table, risk-by-category bars and an "About this scan" note. Section headings no longer end up alone at the bottom of a page, and fixed-in versions print as `7.1.2` instead of `["7.1.2"]`.
- Excel report: scan mode, coverage, duration, TLS and domain expiry in the summary; findings sorted by severity with a *To fix / Observation* column, category labels, confidence, coloured severity cells, frozen header and filters.
- Dashboard: *Highest Risk Assets* grades use the scan grade bands (a 67 score showed C instead of D); category chart labels are readable and no longer cut at 16 characters; recent-scan rows no longer wrap the URL under the favicon. Grade badges are coloured by grade (A green, B blue, C amber, D orange, E/F red).
- Scan coverage: a partial scan lists the scanners skipped by *that* scan, from its own note. The coverage finding is shared by every scan of the target and could show a later scan's list.

#### Dashboard, reports, ticketing and triage

- Dashboard redesign (`core/portfolio.py`): portfolio hero with the portfolio grade ring, headline, average-risk area chart and change since tracking began; KPI tiles (sites, issues to fix, critical and high, scans); *Your sites* cards with grade, score, sparkline, change against the previous scan of the same mode, issues by severity and an unreachable-site warning that keeps the last known issues. Recent scans show the scan mode and score change instead of WHOIS (12 most recent, link to all). *Highest Risk Assets* is now optional (the site cards cover it).
- Reports redesigned (PDF, HTML, Excel): branded cover with the new SentinelWP logo and top priorities; findings grouped by priority (P1–P4) with category, evidence and mitigation; findings by category; WordPress and software inventory (core, theme, plugins with versions, detection source and known vulnerabilities); methodology; disclaimer.
- Security posture over time (`core/scan_history.py`): score chart and comparison with the first and previous scan of the same mode (fixed, improved, new, reclassified, still open) in the reports and on the scan page. Unreachable scans are never a comparison point; a partial scan does not confirm fixes.
- Scan page: posture-over-time card, priority chip per finding, software inventory section. New logo (shield with eye, gradient) in the sidebar, mobile top bar, login, setup and favicon (`core/brand.py`).
- Passive scans list plugins referenced by the home page (asset paths and generator tags such as Site Kit), with versions only from `?ver=` values that look like versions or from generator tags; no readme or directory probes.
- Mandatory justification for false positives: `FALSE_POSITIVE` transitions need a comment of at least 10 characters (`FalsePositiveJustificationError`, UI flash + HTTP 400, API `400 {"error": "Justification required"}`); reason, author and timestamp are stored in `false_positive_reason/by/at`, shown on the finding page and cleared when the finding is reopened. SQLite and PostgreSQL backends.
- `fmt_dt` Jinja filter for readable timestamps.
- Real Jira and ServiceNow ticketing (replaces adapters that returned invented ticket numbers without contacting any server):
  - Jira REST API v2 (Cloud, Server, Data Center) and ServiceNow Table API (`incident`, `sn_si_incident`): create, status sync, close, comment; basic or bearer authentication.
  - **Settings → Integrations** (admin): add, edit, test connection, enable/disable, delete; tokens stored encrypted (`cryptography` Fernet, `WSA_INTEGRATION_KEY` or a key derived from `WSA_SECRET_KEY`), bound to their integration, never displayed; changing URL, username or auth type requires the token again.
  - Finding page: choose the integration, create the ticket (no duplicates while one is open), refresh its status; optional auto-close when the finding is verified, closed or false positive.
  - `core.tasks.sync_ticket_status` now polls the trackers (every 15 minutes in Celery beat) instead of only touching `last_sync_at`.
  - Outbound calls: HTTPS only, no redirects, 1 MiB response cap, per-integration circuit breaker, connect-time SSRF guard (private networks behind `WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK`); audit events for ticket and integration changes.
  - Migration `011_integration_encrypted_credentials` widens `integrations.secret_reference` to `TEXT` on PostgreSQL.
  - Tickets created by the earlier simulated adapters are marked `legacy` (SQLite at start-up, PostgreSQL migration `012_legacy_simulated_tickets`) and never synced or closed, so their invented keys cannot match real issues; the credential-less placeholder integrations are disabled.

### First-party frontend and architecture

#### Findings workspace, frontend and performance

- `/findings`: Status filter aligned with `FindingStatus` (removed *Resolved* / *Accepted*, which matched nothing), *Info* severity, invalid filter values ignored; the *Critical & High (P1 / KEV)* tab now matches its label (critical/high, P1 or KEV) while `?severity=` still narrows it; confidence shown as `95% · HIGH`; asset names linked instead of `Asset #<uuid>`; categories and SLA states humanized; remediation owners and risk-acceptance approvers shown by name (the template read fields that do not exist, so it always said *Unassigned* / `-`); finding titles instead of truncated UUIDs.
- Pagination: `page`/`page_size` parsed safely everywhere (`core.finding_query.parse_page_args`: non-numeric values fall back, `page ≥ 1`, `1 ≤ page_size ≤ 200`), previously an HTTP 500 on `?page=abc`; pagination controls that keep all filters; a page past the end offers a link back.
- Server-side sort (Severity, Priority, SLA due date, Discovered; whitelisted) and bulk *Mark In Progress* / *Mark Remediated* (`POST /findings/bulk-status`, analyst, CSRF, max 200 findings, safe return URL, other tenants' ids skipped).
- Global search palette (`Ctrl+K` / `⌘K`) over assets, findings and business units; `GET /api/v1/search` fixed (it raised `TypeError` on the findings query) and now returns display fields and links only, with `assets:read` + `findings:read` scopes.
- Frontend moved to `static/` (`css/sentinel.css`, `js/app.js`, `js/theme.js`, `js/dashboard.js`) with `?v=<version>` cache busting; no inline scripts or `on*=` handlers left in any template; Chart.js 4.4.1 vendored (npm tarball, SHA-512 checked); Google Fonts dropped for the system font stack; dashboard data passed as a JSON block; widget customizer built with `createElement`/`textContent`.
- CSP tightened to `script-src 'self'` (no `'unsafe-inline'`, no `cdn.jsdelivr.net`), plus `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`; the Nginx sample no longer sets a second, looser CSP.
- `/api/v1/*` writes authenticated only by the session cookie now require the CSRF token (`X-CSRFToken`, form field or JSON key); API-key clients are unaffected.
- SQL `GROUP BY` aggregation (`repository.count_findings_by`, SQLite and PostgreSQL) for the SLA counters, the dashboard severity/category charts and `/metrics`, replacing in-memory loops over up to 2,000 findings; new `get_asset_labels` / `get_finding_titles` lookups.
- PostgreSQL parity: `list_findings` ignored the `created_after` and `category` filters (the dashboard's 24-hour and category drill-downs showed everything); portfolio metrics lacked `open_findings` / `open_critical`, dropped findings without an asset and counted verified/remediated findings as open; *risk accepted* counted the non-existent `ACCEPTED` status on both backends.
- Scan engine: one `ScanContext` per scan shares the homepage response between scanners (fetched once instead of ~6 times); optional `WSA_SCANNER_CONCURRENCY` (default 1, max 4) runs the scanners after WordPress detection on a thread pool with deterministic result order, `on_step` called in order from the calling thread, and cancellation honoured.
- `app.py` split into Flask blueprints under `routes/` (findings, admin, REST API v1, shared helpers): 62 routes moved, URLs, HTTP methods, endpoint names and CSRF exemptions identical (checked rule by rule).

#### Strict CSP, route blueprints and executive report

- CSP `style-src 'self'`: `'unsafe-inline'` is gone. The ~1,180 `style=""` attributes became generated classes in `static/css/utilities.css` (loaded before `sentinel.css`; `!important` mirrors inline precedence, except `display`, `visibility`, `width`, `cursor` and `transition`, which scripts or `prefers-reduced-motion` must still override); conditional styles became conditional classes and progress bars use `w-pct-N` classes through the new `|pct` filter (clamped 0–100). The four page `<style>` blocks moved to `sentinel.css` (the dashboard's mobile header rules stay scoped to the overview with `.page-dashboard`), and the `[style*=…]` selectors were rewritten for the new classes. Checked by full-page pixel diffs on 48 pages × dark/light/mobile (144 screenshots) against the previous version: identical except sub-percent bar widths.
- Row toggles in `app.js` read the computed display instead of the inline style; the asset edit form's read-only URL field had two `style` attributes (the browser ignored the base one) and now gets both.
- All remaining routes left `app.py` for blueprints: `routes/auth.py`, `dashboards.py`, `assets.py`, `scans.py` (including `/finding/<id>/verify` and `POST /api/v1/scans`, so scan dispatch has one patch point), `tenancy.py`, `ops.py`. URL map, methods, endpoint names and CSRF exemptions identical (121 rules, 27 exemptions); `app.py` went from ~3,000 to ~360 lines.
- Executive report export (`/reports/executive/export`): counters come from the portfolio SQL aggregate (new `avg_priority_score`, SQLite and PostgreSQL) and only the top 50 open findings are loaded, ordered by priority in the database, instead of 500 findings filtered in Python (the HTML totals were capped by that limit).
- Removed `templates/remediation.html`, `risk_acceptances.html` and `sla.html`, no longer rendered since `/remediation`, `/sla` and `/risk-acceptances` redirect to the findings tabs.
- `/ready` creates the SQLite schema itself: on a fresh database file it answered 503 until some other request initialized it, because the request hook skips probes.

#### UI

- Design system overhaul (now `static/css/sentinel.css`): new dark/light tokens, theme-aware badges (`color-mix`), consistent inputs/selects with focus ring and custom arrow, button variants (`btn-ghost`, `btn-danger-ghost`), flash messages with icons and dismiss for `success`/`error`/`danger`/`warning`/`info`, uppercase table headers, accessible user menu, skip link, reduced-motion and print styles.
- Responsive layout: off-canvas sidebar with a top bar below 1024 px; login, password reset, access request and setup pages centred without the sidebar offset.
- Finding page: redesigned header and lifecycle bar (the status select no longer stretches across the card), live hint when a justification is required, false-positive justification panel, user names instead of ids.
- Fixed: Settings content overflowing to the right, dashboard severity legend unreadable, duplicated "Highest Risk Assets" chart, broken favicon icons, link colour leaking into link-buttons in light mode, inline form controls ignoring the theme.

#### Platform audit and refactoring

- **Production startup check**: `app.py` now calls `validate_production_config(enforce=True)` when `ENVIRONMENT=production`, as `docs/PRODUCTION_DEPLOYMENT.md` already stated. The web process refuses to start on SQLite, without `SCAN_EXECUTION_BACKEND=celery` or without a broker (`CELERY_BROKER_URL` or `REDIS_URL`).
- **CSV export of scans**: the "Detected Plugins" column always said "N/A". It now lists the WordPress plugins and the Joomla, Drupal, Magento and PrestaShop extensions with their versions. A new "Technology Stack" column was added, and the WordPress column says "Not WordPress (Joomla 3.10.11)" like the reports.
- **Dead code removed**: functions, adapter methods and repository methods nobody called (current-user helpers in `core/authorization.py`, control mappings, business services, the unused `intel_repo` module, three report generators that were never wired up, outbox purge/count duplicates and others). Also removed: four templates whose routes now redirect to tabs (`portfolio_dashboard`, `schedules`, `data_quality_dashboard`, `users`) and about 600 lines of unused imports.
- Tests that patched names no longer imported by their module (so the patch did nothing) now patch the real target.
- **Consistency**: images in `docker-compose.prod.yml` and `docker-compose.sprint11-validation.yml` use `sentinelwp:${SENTINELWP_VERSION:-<current version>}` instead of `4.1.0`. The update checker's User-Agent and `scripts/enterprise_detection_validation.py` read the version from `core/version.py`. `docs/PRODUCTION_DEPLOYMENT.md` names `WSA_SECRET_KEY` (not `SECRET_KEY`). `docs/RISK_SCORING_MODEL.md` gives the real confidence threshold (0.3). The README configuration table adds `ENVIRONMENT`, `DATABASE_URL` / `WSA_DATABASE_PATH`, `HOST` / `PORT`, `LOG_LEVEL` / `LOG_FORMAT`, the broker, the concurrency limits, `WSA_SESSION_COOKIE_SECURE` and `OSV_LIVE_ENRICHMENT_ENABLED`.
- **Refactoring**: Joomla's core components, modules, plugins and templates are listed once, in `core/joomla_core.py`, for both the scanner and the NVD client. The two copies had drifted apart: the NVD client filed CVEs of core modules such as `mod_articles_latest` under an extension, and the scanner reported admin components such as `com_installer` as third-party. The "What we verified" table of the HTML and PDF reports comes from one function (`core.presentation.verified_facts`); the HTML reports of all scans are byte-identical before and after. The probe modules share one set of HTTP helpers.
- `ruff check .` (pyflakes rules, `ruff.toml`) reports nothing.

### Other fixes

- A partial scan that never ran the header, TLS or plugin checks still got a grade, and the grade was too good: fewer checks meant fewer findings. A full scan of a site whose firewall dropped the scanner after a minute scored B+ although its headers, TLS and plugins were never checked. Such a scan is now "partial, not graded": no score, grade N/A, a note naming the checks that did not run, and the asset keeps its previous risk score. Its findings are still recorded. A partial scan that ran those three checks keeps its grade.
- Active scans paused 75 ms between requests, so a safe-active scan sent its ~200 requests in about 15 seconds. Three of five real sites (Wordfence, and hosting firewalls that block the IP) cut the scan off half-way. `WSA_PROBE_DELAY_MS` now defaults to 500 ms: the same scan takes about 100 seconds, inside the 300-second limit of active scans. Passive scans are not paced.
- The curated CVE-2026-87902 record (WordPress core, CISA KEV) covered every version below 7.1.2, so a site on a patched older branch (6.7.12, for instance) got a false critical. It now uses one range per branch, with that branch's security release (6.7.9, 6.8.10, 7.0.6…). When the Wordfence feed carries the same CVE, the feed record is used and the curated one is dropped. The curated records are now seeded at every feed sync, and again when their content changes.
- The latest release of each WordPress branch came from a table last updated in September (6.7.7 while sites already ran 6.7.12). The local feed's patched versions now raise that table (7.1.5, 6.7.12…), and a branch newer than the table is tracked as well.
- Advisories that Wordfence marks as informational (no fix needed, or theoretical) were reported as MEDIUM vulnerabilities. They are now INFO, titled "Advisory (informational)".
- Plugin versions read from a `<meta name="generator">` tag (WPML, Slider Revolution, Elementor) were treated as low-confidence guesses. They now count as high confidence, like the core version from the same tag. Employee Directory's version comment is recognised.
- Session cookies set by plugins (any name containing "session") are now checked as session cookies. A missing HttpOnly flag on one is MEDIUM; it stays HIGH for login cookies (`wordpress_logged_in`, `PHPSESSID`…).
- "Database Management Tool Exposed: /adminer.php" (HIGH) was raised by any 200 page containing the word "adminer", such as a WordPress page that repeats the requested path. It now needs Adminer's own login form or page. "No HTTP to HTTPS Redirect" (HIGH) is reported only when the plain-HTTP page is the site itself (WordPress assets or the same title as the HTTPS homepage), not a hosting placeholder, a maintenance page or a client-side redirect to HTTPS.
- The PDF report failed (HTTP 500) for a site on an old WordPress core with dozens of advisories: the inventory cell listing them, with every branch's fixed version, grew taller than a page. The cell now lists the 12 most important (KEV first, then by severity) with "… and N more", and shows the fix for the site's own branch only.
- WHOIS: a lookup that did not answer was reported as "WHOIS lookup succeeded" with an unknown registrar. It is now "WHOIS Lookup Unavailable". A domain whose registration expires within 30 days gets "Domain Registration Expiring Soon" (LOW, MEDIUM within 7 days), and one in the redemption or pending-delete state gets a HIGH finding. A domain that the registry has renewed automatically (`autoRenewPeriod`, common for .it and .eu) is not reported as expired, even though WHOIS shows the old expiry date for a few days.
- A scan whose WordPress check timed out, was blocked or skipped called the site "Not WordPress", even when it had found the site's plugins and theme in the same scan. A plugin or theme found under wp-content now proves WordPress (version unknown). Without that evidence, a detector that did not finish gives "Unknown" instead of "Not WordPress".
- A network failure (timeout, refused or reset connection) in one check, such as the TLS handshake, no longer leaves a scan "complete" when it is too isolated to trip the circuit breaker. The scan is marked partial and names the checks and failed requests, and those checks no longer mark findings as fixed. A plain-HTTP (port 80) probe that gets no answer is reported as "HTTP (Port 80) Not Answering" instead: an HTTPS-only site is not a coverage gap.
- Scans whose requests the site's WAF refused with HTTP 503 (Wordfence "access limited", for instance) reported full coverage and a better grade than they had earned, and findings the blocked checks could not see again could be marked fixed. From three 503 answers a scan is now marked partial, with an explanation and the affected checks. Those checks no longer mark findings as fixed.
- `wordpress_test_cookie` is no longer reported as missing SameSite or other cookie flags: WordPress sets it on the login page only to see whether cookies work, and it holds no session.
- DMARC: the policy is read from the `p=` tag only (not `sp=`); `p=reject` is an observation, `p=quarantine` advises moving to `reject`, `p=none` advises `quarantine` then `reject` (the advice no longer talks about `none` for every policy).
- Vulnerability findings describe versions as prose ("Fixed in 7.1.2") instead of raw JSON; findings stored with the old text are tidied when rendered.
- Vulnerability matching: version normalisation, empty ranges, per-record dedup, stable fingerprints, theme CVE matching, update finding for untracked legacy WordPress branches.
- Passive profile limited to homepage/TLS/DNS/WHOIS/security.txt; false positives in exposure, headers, WAF, enumeration and core-advisory checks; sub-directory installs scanned at their root.
- Unified scan engine (`core/scan_engine.py`) for sync, async and Celery runners: async scans now get finding lifecycle processing (fingerprints, SLA, priority), never stay `RUNNING`, honour cancellation, free in-memory progress, keep WordPress version source/confidence; Celery soft time limits and cancellations are no longer swallowed as scanner errors; notifications for new HIGH/CRITICAL findings actually sent.
- Scoring: INFO findings and scanner errors excluded, multipliers for `compromise_indicator`/`rest_api`, breakdown consistent with score, rescoring after false-positive triage, P1 reachable without KEV.
- `INSERT OR REPLACE` on parent tables replaced by UPSERT: re-saving a tenant no longer cascades deletes to its assets, audit log, API keys, etc.
- PostgreSQL adapter: user management methods, `get_scan` with findings, `ensure_default_tenant`, asset monitoring/posture columns mapped in the ORM.
- Duplicate business-unit codes rejected (409 / flash) instead of silently replacing the existing unit.
- Page routes that answer a rejected form with a redirect and an error status (400/403/409) left the browser on a bare "Redirecting..." page; they now serve a page that forwards to the target, keeping the status code.
- Stored XSS: user and integration names were placed inside the JavaScript of `confirm()` delete prompts; the text is now read from a `data-confirm` attribute.
- Ticketing hardening after review: network errors while reading a response, and non-Latin-1 basic-auth passwords, no longer escape as HTTP 500; the integration address policy no longer inherits the scanners' `WSA_ALLOW_PRIVATE_TARGETS` (CGNAT and IPv6 site-local count as private); a failing auto-close keeps the freshly synced status; one broken ticket does not stop the tenant sync; Jira transitions resend with a resolution when the workflow requires it; ServiceNow assignment groups are resolved to a sys_id (urgency/impact were sent as display values) and the incident close code defaults to "Solution provided"; ticket errors redirect instead of answering 502; the create button is disabled after the first click.
- Remediation verification (`POST /finding/<id>/verify`): no longer crashes with `NameError` (missing `ScanResult` import). It now re-scans the finding's asset or its source scan target instead of falling back to `https://example.com`. A disabled asset is refused instead of being auto-authorized, and the finding moves to `VERIFICATION_PENDING` only once the scan is actually dispatched.

### Removed

- Dead `core/auth.py` module and the disabled `scanners/bruteforce_scanner.py`; the `full` profile is an explicit alias of `safe-active`.

### Changed

- "Create Ticket" no longer creates a placeholder integration pointing at `https://jira.internal.local`: without a configured, enabled integration it answers 400. Ticket status is stored normalized (`open`, `in_progress`, `done`).
- Severity: username enumeration and open registration MEDIUM (was HIGH), RSS display names LOW, missing HSTS MEDIUM.
- Silent `except Exception: pass` blocks log at DEBUG level.
- Test suite: outbound network and background scan threads blocked by default; `tests/tenant_reset.py` for explicit tenant resets; random tenant slugs in tests use 12 hex characters (4 collided across runs now that slug conflicts are no longer silently replaced).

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
