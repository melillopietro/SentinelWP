# SentinelWP — Web & Multi-CMS Security Sentinel (v6.0.0 "Aegis")

![version](https://img.shields.io/badge/version-6.0.0-4f46e5) ![python](https://img.shields.io/badge/python-3.10%2B-3776ab) ![license](https://img.shields.io/badge/license-MIT-16a34a)

SentinelWP checks the security of websites without harming them: WordPress in depth, plus Joomla, Magento, Drupal, PrestaShop, Ghost and Shopify. It identifies the technology stack a site runs on (platform, language, server, CDN), the versions, plugins, themes and extensions it exposes, and matches them against a local copy of the Wordfence, NVD and CISA KEV vulnerability data. It also reviews headers, TLS, cookies, DNS mail records, WHOIS and exposed files. Results are graded, tracked over time and exported as PDF, HTML, Excel, CSV or SARIF reports.

Every scan says how much of the site it actually saw. A site that did not answer, cut the scan short or answered with a bot-protection challenge page is never given a falsely good grade.

It runs as a single Flask process on SQLite for local use. In production it runs as a Gunicorn web tier with Celery workers, Redis and PostgreSQL, using the same code.

SentinelWP never guesses passwords, never exploits a vulnerability and never writes to the target.

---

## Contents

- [Quick start](#quick-start)
- [Supported platforms](#supported-platforms)
- [Scan modes](#scan-modes)
- [How results are kept accurate](#how-results-are-kept-accurate)
- [Vulnerability intelligence](#vulnerability-intelligence)
- [Scanning slow or protected sites](#scanning-slow-or-protected-sites)
- [Dashboard, findings and reports](#dashboard-findings-and-reports)
- [Platform features](#platform-features)
- [Production deployment](#production-deployment)
- [Configuration](#configuration)
- [Architecture](#architecture)
- [Tests](#tests)
- [Security and ethics](#security-and-ethics)
- [Changelog and release history](#changelog-and-release-history)

---

## Quick start

You need Python 3.10 or newer (3.12 in production) and Git.

```bash
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP
python3 -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
python3 app.py                     # or: python3 app.py --port 8081
```

Linux packages for the prerequisites:

| Distribution | Command |
|---|---|
| Debian / Ubuntu | `sudo apt-get install -y python3 python3-venv python3-pip git build-essential` |
| RHEL / Fedora / Alma / Rocky | `sudo dnf install -y python3 python3-pip git gcc` |
| Arch / Manjaro | `sudo pacman -S --needed git python python-pip base-devel` |
| macOS | `brew install python3 git` |

Open `http://localhost:8080` (if 8080 is busy, the next free port is used and printed). On first launch:

1. **Create the administrator** (`/setup`). There are no default credentials.
2. **Add the API keys** (`/setup/intel`, optional; you can skip this step). The Wordfence key enables the vulnerability feed and the NVD key raises the NVD rate limit. You can add them later on the Threat Intel page.
3. **Add an asset** (Assets → New) and run a passive scan.
4. **Authorize active scans** for sites you own or have written permission to test (Asset → Authorizations). Safe-active scans are refused without a valid authorization.

---

## Supported platforms

| Platform | Detection (passive) | Safe-active checks | Vulnerability data |
|---|---|---|---|
| **WordPress** | core version, plugins, theme | users (REST API and bypasses, sitemaps, authors), exposed files, plugin and theme probes, XML-RPC, leftovers (`setup-config.php`, `upgrade.php`, TimThumb) | Wordfence feed, curated advisories, CISA KEV |
| **Joomla** | branch, extensions on the homepage | exact version, extension versions, CVE-2023-23752 leak, installer leftovers, registration, listings | NVD core and extension CVEs |
| **Magento 1 / 2** | branch, modules and themes | exact version (`composer.lock`, release notes), `local.xml` / `env.php` backups, `/setup/`, logs, listings, Web API, GraphQL | NVD core and extension CVEs |
| **Drupal** | major version (`X-Generator`), modules | `CHANGELOG.txt` version, module versions, JSON:API and `/user/N` accounts, installer | NVD core and module CVEs |
| **PrestaShop** | modules | `CHANGELOG.txt` version, module versions, `/install/`, configuration backups, back office | NVD core and module CVEs |
| **Ghost** | headers and assets | version from the admin API, authors sitemap, admin login | NVD core CVEs |
| **Shopify** | headers and cookies | theme, `asyncLoad()` apps, public `/products.json` | — (SaaS) |
| **Others** | WooCommerce, OpenCart, Odoo, TYPO3, HubSpot, Wix, Squarespace, Webflow, Jimdo; PHP, ASP.NET, Java; Apache, nginx, OpenResty, LiteSpeed, IIS; Cloudflare, Fastly, CloudFront, Akamai; Next.js, Nuxt | — | end-of-life status |

A shop with a WordPress blog in a sub-directory (`/blog/`) shows both. A platform branch past its end of life gets its own finding.

---

## Scan modes

| Mode | What it requests from the site | Authorization |
|---|---|---|
| **Passive** (default) | The homepage over HTTPS and HTTP, TLS handshakes and `security.txt`. DNS (SPF, DMARC) and WHOIS go to third-party services, not to the site. | Not required |
| **Safe-active** | Everything above, plus non-destructive requests to known WordPress paths: user enumeration (REST API and its bypasses, users sitemaps, author archives, oEmbed, login error messages), exposed files (`.env`, `.git`, `debug.log`, database dumps, `adminer.php`, `phpinfo.php`, `setup-config.php`, `upgrade.php`, TimThumb), plugin and theme probes, `robots.txt`, XML-RPC, REST API and PHP webshell indicators. On Joomla, Magento, Drupal, PrestaShop, Ghost and Shopify sites, the platform checks described below. | Required |
| **Full** | Alias of safe-active, kept for API clients and saved schedules. | Required |

`safe_active` and `safe-active` are both accepted. Active scans pause 500 ms between requests and cap each check at 300 requests.

What every scan reports:

- **WordPress core**: version and its source (meta generator, feeds, assets), known vulnerabilities, and the security release for the branch. A branch older than every tracked branch is reported as outdated.
- **Plugins and themes**: slug, version and how reliable that version is (see below), with known vulnerabilities.
- **HTTP headers**: HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/CORP. Also server version disclosure and the HTTP to HTTPS redirect.
- **TLS**: protocol versions, certificate validity and expiry.
- **Cookies**: Secure, HttpOnly and SameSite. Login cookies missing HttpOnly are HIGH, other session cookies MEDIUM. `wordpress_test_cookie` is ignored.
- **Mail and domain**: SPF, DMARC policy (`p=` tag), WHOIS registrar and expiry. A registration that expires within 30 days, or has already expired, gets a finding.
- **WAF** presence and **security.txt** (RFC 9116).
- **WordPress users** (safe-active), the techniques of a WordPress assessment: `/wp-json/wp/v2/users`, and when that is blocked the same route through `index.php?rest_route=`, a different letter case (`/wp/v2/Users`), the single-user route and post authors via `?_embed`; the users sitemaps (`wp-sitemap-users-1.xml`, Yoast / Rank Math `author-sitemap.xml`); `?author=N`, falling back to `/index.php?author=N` and an extra parameter when a WAF blocks the plain form; oEmbed authors; the login form's error message for one made-up username. The password-reset form is not used: it would email real users.
- **WordPress leftovers** (safe-active): `wp-admin/setup-config.php` on a site without `wp-config.php` (CRITICAL: anyone can install it), `upgrade.php` asking for a database update, and TimThumb in the active theme (HIGH up to 2.8.13, CVE-2011-4106).
- **Technology**: what the site runs on, read from the homepage with no extra request. Platforms (Joomla, Drupal, Magento 1 and 2, PrestaShop, Shopify, WooCommerce, OpenCart, Odoo, TYPO3, Ghost, Wix, Squarespace, Webflow, Jimdo), the language (PHP, ASP.NET, Java), the web server, the CDN and JavaScript frameworks (Next.js, Nuxt). Each platform needs strong evidence: a generator tag, a product header (Drupal's `X-Generator` and its `Expires: 19 Nov 1978`, Magento's `X-Magento-*`, Shopify's `X-ShopId` / `X-Sorting-Hat-PodId`, `X-Ghost-Cache-Status`, `X-Content-Encoded-By: Joomla`) or a path only that product uses; a cookie or a generic path alone is not enough. A site that is not WordPress shows its platform ("Joomla 3.x", "Magento 1.x") instead of "Not WordPress". The third-party extensions the homepage names (Joomla components, modules, plugins and templates; Drupal, PrestaShop and Magento modules and themes; Shopify theme and apps) are listed in passive mode too, with no extra request, and matched against the extension CVEs from NVD. A platform branch past its end of life gets a finding: MEDIUM, HIGH once unsupported for more than three years (Magento 1, Joomla 3, Drupal 7…). PHP below 8.2 is reported by the header check.
- **Joomla, Magento, Drupal, PrestaShop, Ghost and Shopify** (safe-active): the exact version, from `/administrator/manifests/files/joomla.xml` or the en-GB language manifest (Joomla) and `RELEASE_NOTES.txt` (Magento 1; Magento 2 publishes only its branch at `/magento_version`). An exact version is matched against the core CVEs from NVD. Magento 2 gets its exact version from a readable `composer.lock`, `composer.json` or `vendor/composer/installed.json`. Each exposure is confirmed by the page content, not by HTTP 200:
  - **Joomla**: the REST API leaking the configuration and the user list (CVE-2023-23752, probed only when the version may be 4.0.0–4.2.7), `configuration.php` backups, a leftover `/installation/` or Akeeba `kickstart.php` (CRITICAL), open self-registration, directory listing of the extension, cache, log and tmp folders, and the administrator login. Third-party components, modules, plugins and the template are listed from the homepage, with the version from their XML manifest.
  - **Magento**: `app/etc/local.xml` or `env.php` backups, the `/setup/` tool (CRITICAL when the store is not installed: anyone could install it), `var/log` files, directory listing of `var/`, `media/` and `app/etc/` (HIGH for backups, configuration and paid downloads), the Connect Manager (`/downloader/`), Web API anonymous access, GraphQL introspection and the admin login. Third-party modules and themes are listed from the static file paths.

  - **Drupal**: version from `CHANGELOG.txt` (7) or `core/CHANGELOG.txt` (8, 9); contributed modules and themes with the version of their `.info.yml` / `.info` (`8.x-3.4` is matched as 3.4); account names from JSON:API (`/jsonapi/user/user`) and `/user/N` redirects; a reachable installer (CRITICAL).
  - **PrestaShop**: version from `docs/CHANGELOG.txt`; modules with the version of their `config.xml`; a leftover `/install/` (CRITICAL); `parameters.php` / `parameters.yml` / `settings.inc.php` backups (CRITICAL); the back office on a short list of common paths (`/admin123/`, `/backoffice/`…).
  - **Ghost**: version from `/ghost/api/admin/site/` (major.minor only, so not CVE-matched); staff from `/sitemap-authors.xml`; the admin login.
  - **Shopify** (SaaS: no core version or server files): theme and installed apps from the homepage (`Shopify.theme`, the `asyncLoad()` script list), the public `/products.json` catalog.
  - **Magento** also: every front-end module from the theme's `requirejs-config.js`, and a public `/rest/default/schema`; **Joomla** also: the version from `README.txt` when the manifests are blocked.

  Findings name the exposed keys (`password`, `user`…), never their values; log files and listings are reported by URL and never copied; the Joomla API's email addresses are not stored. Not done on purpose: login brute force, password-reset abuse and exploits (Shoplift, CosmicSting…), which are matched from the version instead. Extensions are matched against the extension CVEs from NVD (see below): a confirmed version gets the CVEs whose range contains it; an unknown version gets one LOW "Potential Exposure" listing the component's CVEs; a CVE that NVD never analysed (no CPE) is only used while the version is unknown.

Grades come from a 0–100 risk score: A+ below 15, then A, B+, B, C+, C, D, E, and F from 85. INFO findings never raise the score.

---

## How results are kept accurate

Each rule below exists because the earlier behaviour produced wrong results on real sites.

**Coverage: complete, partial or unreachable.** Every scan says how much of the site it actually saw.

- **Unreachable**: the site never answered. The scan gets no score and grade `N/A`, and the asset's data is left untouched. A dead site is not rated A+.
- **Partial**: some checks could not finish. Causes include:
  - a time limit was reached;
  - five network failures in a row, or five HTTP 429 answers in a row (circuit breaker);
  - a single isolated network failure, such as a TLS handshake timeout;
  - three or more HTTP 503 answers from a WAF (Wordfence "access limited", for example).

  The scan page names the checks affected. Findings that only those checks could confirm are not marked fixed, and the technology inventory is not pruned. When the header, TLS or plugin checks never ran, the scan is **not graded** (score empty, grade `N/A`) and the asset keeps its previous risk score: with most checks missing, the grade would look better than the site deserves.
- **Bot-protection challenge** (a kind of partial scan): the homepage was a CAPTCHA or JavaScript challenge page (BitNinja, Cloudflare, Sucuri, Imperva, DDoS-Guard) instead of the site. The scanners saw that page, not the site. BitNinja's page even carries decoy `WordPress 2.5` and `Joomla! 1.5` generator tags, which once produced a scan with 273 false CVEs. Such a scan is not graded, WordPress is "Unknown", nothing is marked fixed, and the asset is left as it was. The page itself is never fingerprinted, and the WAF finding names the vendor.
- **Complete**: every check finished.

**WordPress detection.**

- A detector that timed out gives "Unknown", not "Not WordPress".
- A plugin or theme found under `wp-content` proves the site is WordPress, even when its version is unknown.

**Version confidence.** Each plugin or theme version carries a confidence:

- **High**: versions declared by the site itself, such as a `<meta name="generator">` tag or a plugin's version comment.
- **Low**: versions inferred from an asset's `?ver=` parameter. These are shown with 50% confidence, because themes and caches often rewrite that parameter.

**Evidence over keywords.** Exposure findings need the file's real content:

- a login form versus a dashboard;
- real `debug.log` lines;
- Adminer's own login form, not a page that merely repeats "adminer.php";
- a soft-404 check for pages that answer 200 to everything.

An HTTP page without a redirect is reported only when it is the site itself, not a hosting placeholder or a client-side redirect.

**Triage.** Marking a finding as a false positive needs a written justification. The finding is then removed from the score and the change is written to the audit log. Open findings stay open until a later scan, whose coverage includes the check, no longer sees them.

---

## Vulnerability intelligence

Matching happens locally: a scan sends no request to a vulnerability service.

| Source | Use |
|---|---|
| **Wordfence Intelligence v3** | WordPress core, plugin and theme vulnerabilities with affected ranges, patched versions and CVSS. Needs an API key. |
| **CISA KEV** | Marks vulnerabilities known to be exploited in the wild. |
| **NVD** | CVE enrichment (optional key), and the core CVEs of **Joomla, Magento, Drupal, PrestaShop and Ghost**, cross-referenced by CPE (`joomla:joomla!`, `magento:magento`, `adobe:magento`, `adobe:magento_open_source`, `drupal:drupal`, `prestashop:prestashop`, `ghost:ghost` for Node.js only) and stored in the same format as the Wordfence records. Magento keeps Open Source / Community entries only (Commerce numbers its releases differently); a Magento or Drupal range with no lower bound starts at its major release, so it cannot match Magento 1 or Drupal 7. **Extension CVEs**: Joomla by keyword (CPE `target_sw` joomla!, or the `com_`/`mod_`/`plg_` name for the component CVEs NVD never analysed), Drupal, PrestaShop and Magento by `target_sw`; each record is stored under the names an extension is looked up by (`joomla:com_k2`, `joomla:product:k2`, `drupal:product:webform`). First run: 974 Joomla, 562 Drupal, 193 PrestaShop and 10 Magento extension records. |
| **WordPress.org** | Plugin popularity (active installs). |
| **SentinelWP curated advisories** | Records for high-profile advisories that the feeds have not caught up with yet, with one affected range per branch. When the feed carries the same CVE, the feed record wins. |

How matching works:

- **Per-branch backports.** WordPress fixes old branches too, for example 6.7.12 or 5.2.31. Affected ranges are read per branch, so a site on a patched old branch is not reported as vulnerable. The latest release for each branch is the newer of SentinelWP's table and the newest patched version in the feed.
- **Informational advisories.** Wordfence marks some advisories as informational. They are shown as INFO with the title "Advisory (informational)".
- **Refresh.** Feeds are downloaded again once they are older than 24 hours (`VULN_INTEL_STALE_AFTER_HOURS`). The check runs every 30 minutes, in the app or in Celery beat.
- **Wordfence rate limit.** Wordfence limits feed downloads. When it answers 429, the sync waits 1, 2, 4, 8 and then 24 hours, or `Retry-After` when sent, instead of retrying.

**API keys and status.** Keys are stored in the database and are never shown again; only the last four characters appear as a hint. A new NVD key is checked before it is saved, and every key change is written to the audit log.

The **API status** cards on the Threat Intel page show, for each API:

- whether the key is valid;
- the limit and the remaining requests (NVD: 50 per 30 s with a key, 5 without, counted locally);
- requests made today;
- the last feed download and the next allowed attempt.

---

## Scanning slow or protected sites

- **Time limits.** The scanner phase stops after 180 s (passive) or 300 s (safe-active), and the scan is marked partial. For slow shared hosting, raise the limit, for example `WSA_SCAN_MAX_DURATION_SECONDS=900`.
- **WAFs and firewalls.** Some hosts start dropping or refusing requests during an active scan (503, timeouts, TLS resets), and may keep the scanning IP blocked for a while afterwards.
  - Run a passive scan first.
  - Ask the site owner to allow-list the scanner's IP before an active scan.
  - If a scan was cut short, run it again later rather than reading a partial result as clean.
- **Geo-blocking.** Some sites answer only from certain countries or networks. If a site is unreachable from the scanner but works in your browser, scan from the same network (for example through a VPN).
- **Isolated failures.** A single timeout on one check (TLS, `security.txt`) makes the scan partial and names the check. Running the scan again usually completes it.

---

## Dashboard, findings and reports

- **Dashboard**: portfolio grade and risk trend, one card per site (grade, sparkline, change since the previous scan of the same mode), and the *Exposure by Severity* and *Top Risk Categories* panels. Widgets can be enabled per browser.
- **Findings workspace**: filters by status, severity, priority (P1 48 h, P2 7 days, P3 14 days, P4 30 days), SLA and CISA KEV. Also offers server-side sorting, bulk status changes, and Jira and ServiceNow tickets.
- **Scan page**: coverage banner, posture-over-time chart, what changed (fixed, new, no longer seen), priority per finding, and the software inventory: WordPress core, themes and plugins, or the site's platform with its known CVEs, its technologies and its Joomla extensions or Magento modules.
- **Reports**: PDF, self-contained HTML, Excel (with *Trend* and *Software* sheets), SARIF 2.1.0 and CSV. Each report opens with an executive summary and action plan. "What we verified" opens with the **technology stack** ("Joomla 3.10.11 (CMS, end of life since 2023-08, 38 known vulnerabilities) · PHP 5.6.40 (end of life) · Apache"), on the scan page and in every report. For a site that is not WordPress the report is titled *Website Security Assessment* and the inventory lists the platform, its technologies and extensions, with their CVEs, instead of an empty WordPress table. Every finding carries its mitigation.
- **Technology inventory** (Assets → Technologies): WordPress core, plugins and themes across all assets, with drill-down to the affected sites.

---

## Platform features

- **Multi-tenant workspaces** with roles (Admin, Analyst, Viewer). Cross-tenant access answers 404.
- **Scan authorizations** for active scans, checked again by the worker just before the scan runs.
- **Append-only audit log** with secrets redacted.
- **OIDC single sign-on**, with full ID-token validation.
- **Scheduled scans** (every 12 h, 24 h or 7 days), with duplicate-free claims in Celery beat.
- **Notifications** for new HIGH and CRITICAL findings, by e-mail, webhook, Slack or Teams.
- **REST API** under `/api/v1` (API keys, or a session plus CSRF token). `Ctrl+K` / `⌘K` opens global search.
- **SSRF protection**: target IPs are checked at connect time, private networks are blocked, and responses are capped at 10 MiB.
- **Strict Content-Security-Policy** (`script-src 'self'`, `style-src 'self'`) with no inline scripts or styles. Chart.js is vendored.
- **Health and metrics**: `/health` and `/ready` probes, and `/metrics` for Prometheus (token or private networks only).

---

## Production deployment

The production stack in [`docker-compose.prod.yml`](docker-compose.prod.yml) runs these services:

- an Nginx TLS gateway;
- the Gunicorn web tier;
- Celery workers (`scan`, `intel`, `maintenance` queues) and Celery beat;
- PostgreSQL 16 and Redis 7;
- a one-off migration job.

Containers run as a non-root user on read-only filesystems.

```bash
cp .env.production.example .env.production && chmod 600 .env.production
bash scripts/validate_prod_env.sh .env.production
bash scripts/generate_self_signed_cert.sh            # or install a real certificate
docker compose -f docker-compose.prod.yml build
docker compose -f docker-compose.prod.yml up -d db redis
docker compose -f docker-compose.prod.yml run --rm migrate
docker compose -f docker-compose.prod.yml up -d
bash scripts/verify_deployment.sh --host 127.0.0.1
```

Set `SCAN_EXECUTION_BACKEND=celery` in production. Give the web tier and the workers the same `WSA_SECRET_KEY` or `WSA_INTEGRATION_KEY`, so that workers can decrypt the integration tokens.

Guides:

- [Ubuntu deployment](docs/DEPLOYMENT_UBUNTU.md)
- [Production configuration](docs/PRODUCTION_CONFIGURATION.md)
- [Security hardening](docs/SECURITY_HARDENING.md)
- [Backup and recovery](docs/BACKUP_RECOVERY.md)
- [Upgrade and rollback](docs/UPGRADE_ROLLBACK.md)
- [Operations runbook](docs/OPERATIONS_RUNBOOK.md)
- [Detection integrity](docs/ENTERPRISE_DETECTION_INTEGRITY.md)
- [Integrations](docs/INTEGRATIONS.md)
- [SSO / OIDC](docs/SSO_OIDC.md)

---

## Configuration

Environment variables (defaults in [`config.py`](config.py)):

| Variable | Default | Description |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` turns on the startup checks: PostgreSQL, Celery, broker, strong secret, secure cookies. |
| `DATABASE_URL` / `WSA_DATABASE_PATH` | SQLite at `data/wsa.db` | PostgreSQL URL (required in production) or path of the SQLite file. |
| `HOST` / `PORT` (or `WSA_HOST` / `WSA_PORT`) | `0.0.0.0` / `8080` | Address of the development server (`app.py --port` overrides it). |
| `LOG_LEVEL` / `LOG_FORMAT` | `INFO` / `text` (`json` in production) | Logging level and format. |
| `REDIS_URL` / `CELERY_BROKER_URL` | *(empty)* | Celery broker; one of them is required in production. |
| `MAX_CONCURRENT_SCANS_GLOBAL` / `_PER_TENANT` / `_PER_ASSET` | `25` / `5` / `1` | Concurrent scan limits of the job queue. |
| `WSA_MAX_CONCURRENT_SCANS` | `5` | Parallel targets in a batch scan. |
| `WSA_SESSION_COOKIE_SECURE` | `false` (dev), `true` (prod) | Sends the session cookie over HTTPS only; mandatory in production. |
| `OSV_LIVE_ENRICHMENT_ENABLED` | `false` | Queries OSV live during scans. |
| `WORDFENCE_API_KEY` / `NVD_API_KEY` | *(empty)* | API keys. Keys saved in the UI take precedence. |
| `VULN_INTEL_ENABLED` | `true` | Turns vulnerability intelligence on or off. |
| `VULN_INTEL_STALE_AFTER_HOURS` | `24` | Feeds older than this are downloaded again. |
| `VULN_INTEL_SYNC_INTERVAL_MINUTES` | `30` | How often feed freshness is checked. |
| `VULN_INTEL_RETENTION_MONTHS` | `24` | Keeps records published within this many months. |
| `SCAN_EXECUTION_BACKEND` | `local` (dev), `celery` (prod) | Where scans run. |
| `WSA_SCAN_MAX_DURATION_SECONDS` | `180` passive, `300` safe-active | Time limit of the scanner phase (0 = off). |
| `WSA_CONNECT_TIMEOUT` / `WSA_READ_TIMEOUT` | `5` / `10` | Scanner HTTP timeouts in seconds (the older `WSA_REQUEST_TIMEOUT` sets both). |
| `WSA_SCAN_MAX_CONSECUTIVE_TIMEOUTS` | `5` | Consecutive network failures that open the circuit breaker (0 = off). |
| `WSA_SCAN_MAX_CONSECUTIVE_RATE_LIMITS` | `5` | Consecutive HTTP 429 answers that open the circuit breaker (0 = off). |
| `WSA_PROBE_DELAY_MS` | `500` | Pause between requests in active scans. |
| `WSA_RETRY_AFTER_CAP_SECONDS` | `3` | Longest `Retry-After` honoured after a 429. |
| `WSA_SCANNER_MAX_REQUESTS` | `300` | Most requests one check sends in one scan (0 = off). |
| `WSA_SCANNER_CONCURRENCY` | `1` | Checks run in parallel after WordPress detection (max 4). |
| `WSA_SCANNER_TLS_VERIFY` | `false` | Verifies the target's certificate. Off by default so that broken certificates can be reported. |
| `WSA_SCANNER_USE_ENV_PROXY` | `false` | Lets scanners use `HTTP(S)_PROXY`. |
| `WSA_TEST_TARGET_ALLOWLIST` | *(empty)* | Non-production only: private hosts that may be scanned (lab targets). |
| `TECH_INVENTORY_STALE_DAYS` | `30` | Removes inventory entries not seen for this many days. |
| `WSA_PLATFORM_TENANT_ID` | `default-tenant` | Tenant whose admins are platform admins (database export and import, tenant offboarding). |
| `WSA_SECRET_KEY` / `WSA_SECRET_KEY_FILE` | generated / `data/.secret_key` | Session and encryption secret. Set it explicitly in production. |
| `OIDC_EXPECTED_ISSUER` / `OIDC_DEFAULT_TENANT_ID` | — | SSO settings. |
| `WSA_METRICS_TOKEN` / `WSA_METRICS_PUBLIC` | *(empty)* / `false` | Access to `/metrics`. |
| `SENTINELWP_PUBLIC_URL` | *(empty)* | Base URL used for links in tickets and notifications. |

---

## Architecture

- `app.py`: Flask app, middleware and CSP. Routes are blueprints in `routes/` (`auth`, `dashboards`, `assets`, `scans`, `findings`, `admin`, `tenancy`, `api_v1`, `ops`).
- `core/scan_engine.py`: the one scan engine used by the local, async and Celery runners. Its pipeline is: scanners → vulnerability matching and score → finding lifecycle → asset posture → inventory → differential → notifications.
- `core/scan_coverage.py`: the complete, partial and unreachable rules. `scanners/scan_context.py`: the shared homepage response, circuit breaker, 503 and failure tracking.
- `scanners/`: one module per check. Profiles are in `scanners/orchestrator.py`.
- `core/vulnerability_intelligence/`: feed clients, local store, version matcher, curated advisories and API status.
- `core/presentation.py`, `reports/`: the shared presentation layer for the scan page and the PDF, HTML and Excel reports.
- Persistence: SQLite (WAL) in `core/repository.py` for development, and PostgreSQL with SQLAlchemy 2 and Alembic in `core/db/`.
- `templates/`, `static/`: Jinja pages, `sentinel.css`, `app.js` and `dashboard.js`, and vendored libraries.

---

## Tests

```bash
.venv/bin/python -m pytest -q
ruff check .        # pyflakes rules, configured in ruff.toml; must report nothing
```

The suite blocks outbound network connections (loopback test servers are allowed) and starts no background scans. Mark a test `allow_network` or `allow_background_scans` to opt out.

---

## Security and ethics

- Scan only sites you own or have written permission to test. Active scans require a recorded authorization.
- No default credentials. No credential guessing, exploitation or writes to the target.
- Secrets found in exposed files are redacted before they are stored.
- Passive scans send no request beyond the homepage, TLS and `security.txt`.

Hardening of the platform itself:

- Content Security Policy without `'unsafe-inline'` (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, a strict `Referrer-Policy`; all front-end assets are served locally (Chart.js vendored).
- Sessions are checked against the database on every request; logout and cookie-authenticated API writes need the CSRF token; API keys carry scopes, and viewers cannot write.
- OIDC sign-in validates every ID-token claim; integration tokens are stored encrypted and never displayed.
- Scanner and integration connections are checked against SSRF at connect time (DNS rebinding included).
- In production (`ENVIRONMENT=production`) the app refuses to start on SQLite, without Celery and a broker, with a weak `WSA_SECRET_KEY` or with insecure session cookies.

---

## Changelog and release history

| Version | Date | Highlights |
|---|---|---|
| **6.0.0 "Aegis"** | 2026-12-17 | Web and multi-CMS assessment (Joomla, Magento, Drupal, PrestaShop, Ghost, Shopify), technology stack, core and extension CVEs from NVD; honest coverage (unreachable, partial, not graded, bot-protection challenge); security hardening (strict CSP, CSRF, OIDC, production fail-closed); first-party frontend and blueprints; real Jira and ServiceNow ticketing. |
| 5.1.0 "Horizon" | 2026-12-09 | Canonical technology inventory, PostgreSQL/SQLite parity, finding title catalog, scanner 4xx/5xx accuracy. |
| 5.0.0 "Horizon" | 2026-11-03 | Composable dashboard widgets, site favicons, light/dark analytics. |
| 4.2.0 | 2026-11-03 | Dashboard analytics, REST API scans, finding titles catalog, 11 false-positive vectors fixed. |
| 4.1.1 | 2026-10-30 | Functional audit remediation, business unit governance, executive PDF. |
| 4.1.0 | 2026-10-11 | Production Docker packaging, PostgreSQL and Celery HA, SSRF defence in depth. |

The full list of changes, with upgrade notes, is in [CHANGELOG.md](CHANGELOG.md). The app shows the same history under Settings → Changelog.

## License

MIT. See [LICENSE](LICENSE).
