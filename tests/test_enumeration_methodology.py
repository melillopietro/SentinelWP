"""Enumeration techniques of a WordPress / Joomla / Magento assessment, and
their place in the inventory, the action plan and the reports. No network:
every page is faked.

WordPress: REST user bypasses (?rest_route on index.php, letter case, single
user, ?_embed), users sitemaps, ?author= forms that slip past a WAF rule,
setup-config.php, upgrade.php, TimThumb.
Joomla: extensions and their manifest version, API user list
(CVE-2023-23752), open registration, /installation/, kickstart.php,
directory listing.
Magento: exact version from composer files, setup tool / installer, logs,
directory listing, Web API anonymous access, GraphQL introspection, modules
and themes.
"""
import json

from core.models import Finding, ScanResult, ScanStatus, Severity
from core.presentation import findings_by_priority, software_inventory, technology_rows, technology_stack
from scanners.enumeration_scanner import EnumerationScanner
from scanners.exposure_scanner import ExposureScanner
from scanners.platform_probe_scanner import (
    PlatformProbeScanner, extension_version_from_manifest, is_magento_log, joomla_api_usernames,
    joomla_extensions_from_html, magento_extensions_from_html, magento_version_from_composer,
)
from tests.test_scan_coverage_false_green import client_for  # noqa: F401, F811  (fixture)

BASE = "https://www.example.it"


class _Resp:
    def __init__(self, status=200, text="", headers=None, data=None):
        self.status_code = status
        self.text = text if data is None else json.dumps(data)
        self.headers = headers or {}
        self.cookies = []
        self._data = data

    def json(self):
        if self._data is None:
            return json.loads(self.text)
        return self._data

    def __bool__(self):  # requests.Response is falsy on 4xx/5xx
        return self.status_code < 400


def _router(pages, requested=None):
    def get(url, **kw):
        path = url.replace(BASE, "") or "/"
        if requested is not None:
            requested.append(path)
        return pages.get(path, _Resp(404, "<title>404 Not Found</title>"))
    return get


# ---------------------------------------------------------------------------
# WordPress users
# ---------------------------------------------------------------------------

def test_rest_bypass_through_letter_case_when_the_route_is_blocked():
    scanner = EnumerationScanner(BASE)
    scanner._get = _router({
        "/wp-json/wp/v2/users": _Resp(403),
        "/?rest_route=/wp/v2/users": _Resp(403),
        "/index.php?rest_route=/wp/v2/users": _Resp(403),
        "/wp-json/wp/v2/Users": _Resp(data=[{"id": 1, "slug": "admin", "link": "/author/admin/"}]),
    })
    scanner._check_rest_api_users()
    bypass = [f for f in scanner.findings if f.title.startswith("REST API User Enumeration Bypass")]
    assert len(bypass) == 1
    assert bypass[0].title == "REST API User Enumeration Bypass: case-changed route"
    assert bypass[0].severity == Severity.MEDIUM and bypass[0].raw_data["usernames"] == ["admin"]


def test_rest_bypass_is_not_tried_when_the_users_endpoint_is_open():
    requested = []
    scanner = EnumerationScanner(BASE)
    scanner._get = _router({"/wp-json/wp/v2/users": _Resp(data=[{"id": 1, "slug": "editor", "link": "x"}])},
                           requested)
    scanner._check_rest_api_users()
    assert "/wp-json/wp/v2/Users" not in requested


def test_embedded_post_authors_are_users():
    posts = [{"id": 9, "_embedded": {"author": [{"id": 2, "slug": "mrossi", "link": "/author/mrossi/"}]}},
             {"id": 10, "_embedded": {"author": [{"id": 2, "slug": "mrossi", "link": "/author/mrossi/"}]}}]
    assert EnumerationScanner._rest_user_labels(posts) == ["mrossi"]
    assert EnumerationScanner._rest_user_labels({"id": 1, "slug": "admin", "link": "x"}) == ["admin"]
    # A post or an error object is not a user.
    assert EnumerationScanner._rest_user_labels({"code": "rest_no_route", "message": "x"}) == []
    assert EnumerationScanner._rest_user_labels([{"id": 9, "title": {"rendered": "Hello"}}]) == []


def test_users_sitemap_lists_author_slugs():
    sitemap = ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
               f"<url><loc>{BASE}/author/mrossi/</loc></url><url><loc>{BASE}/author/lbianchi/</loc></url></urlset>")
    scanner = EnumerationScanner(BASE)
    scanner._get = _router({"/wp-sitemap-users-1.xml": _Resp(text=sitemap),
                            "/author-sitemap.xml": _Resp(text=sitemap)})
    scanner._check_sitemap_users()
    (f,) = scanner.findings
    assert f.title == "Sitemap User Enumeration" and f.severity == Severity.MEDIUM
    assert f.raw_data["usernames"] == ["mrossi", "lbianchi"]


def test_sitemap_soft_404_is_not_a_sitemap():
    scanner = EnumerationScanner(BASE)
    scanner._get = _router({"/wp-sitemap-users-1.xml": _Resp(text="<html>/author/admin/ home</html>")})
    scanner._check_sitemap_users()
    assert scanner.findings == []


def test_author_enumeration_slips_past_a_waf_rule_on_the_plain_form():
    scanner = EnumerationScanner(BASE)
    pages = {"/?author=1": _Resp(403)}
    for i in range(1, 3):
        pages[f"/index.php?author={i}"] = _Resp(301, headers={"Location": f"{BASE}/author/user{i}x/"})
    scanner._get = _router(pages)
    scanner._check_author_archives()
    f = next(f for f in scanner.findings if f.raw_data.get("url_form"))
    assert f.raw_data["url_form"] == "/index.php?author=N" and f.raw_data["waf_bypass"] is True
    assert set(f.raw_data["usernames"]) == {"user1x", "user2x"}


def test_a_network_error_on_the_plain_form_is_not_a_block():
    scanner = EnumerationScanner(BASE)
    calls = []

    def get(url, **kw):
        calls.append(url.replace(BASE, ""))
        return None
    scanner._get = get
    scanner._check_author_archives()
    assert "/index.php?author=1" not in calls and "/?author=2" in calls


# ---------------------------------------------------------------------------
# WordPress exposures
# ---------------------------------------------------------------------------

def test_setup_wizard_of_an_unconfigured_site_is_critical():
    scanner = ExposureScanner(BASE)
    page = ('<html><body><form method="post" action="setup-config.php?step=2"><input name="dbname">'
            '<input name="uname"></form></body></html>')
    scanner._get = _router({"/wp-admin/setup-config.php": _Resp(text=page)})
    scanner._check_setup_config()
    (f,) = scanner.findings
    assert f.severity == Severity.CRITICAL and "setup-config.php" in f.title


def test_setup_wizard_of_a_configured_site_is_not_reported():
    scanner = ExposureScanner(BASE)
    page = "<p>The file 'wp-config.php' already exists. If you need to reset ...</p> setup-config.php?step="
    scanner._get = _router({"/wp-admin/setup-config.php": _Resp(text=page)})
    scanner._check_setup_config()
    assert scanner.findings == []


def test_pending_database_update():
    scanner = ExposureScanner(BASE)
    page = "<h1>Database Update Required</h1><a href='upgrade.php?step=1&amp;backto='>Update</a>"
    scanner._get = _router({"/wp-admin/upgrade.php": _Resp(text=page)})
    scanner._check_upgrade_php()
    (f,) = scanner.findings
    assert f.severity == Severity.MEDIUM


def _timthumb(body, status=400):
    home = _Resp(text='<link href="/wp-content/themes/oldtheme/style.css">')
    return {"/": home, "/wp-content/themes/oldtheme/timthumb.php": _Resp(status, body)}


def test_vulnerable_timthumb_is_high_and_proves_its_cve():
    scanner = ExposureScanner(BASE)
    scanner._get = _router(_timthumb("<h1>A TimThumb error has occured</h1>No image specified"
                                     "<br />TimThumb version : 2.8.10"))
    scanner._check_timthumb()
    (f,) = scanner.findings
    assert f.title == "TimThumb Script Exposed (2.8.10)" and f.severity == Severity.HIGH
    assert f.cve_id == "CVE-2011-4106" and f.raw_data["reports_cve"] is True


def test_fixed_timthumb_is_low():
    scanner = ExposureScanner(BASE)
    scanner._get = _router(_timthumb("A TimThumb error has occured<br />TimThumb version : 2.8.14"))
    scanner._check_timthumb()
    (f,) = scanner.findings
    assert f.severity == Severity.LOW and f.cve_id is None


def test_a_page_that_only_mentions_timthumb_is_not_the_script():
    scanner = ExposureScanner(BASE)
    scanner._get = _router(_timthumb('<img src="/timthumb.php?src=a.jpg"> home page', status=200))
    scanner._check_timthumb()
    assert scanner.findings == []


def test_no_theme_no_timthumb_probe():
    requested = []
    scanner = ExposureScanner(BASE)
    scanner._get = _router({"/": _Resp(text="<html>no theme</html>")}, requested)
    scanner._check_timthumb()
    assert requested == ["/"] and scanner.findings == []


# ---------------------------------------------------------------------------
# Joomla
# ---------------------------------------------------------------------------

JOOMLA_HOME = ('<html><head><meta name="generator" content="Joomla! - Open Source Content Management" />'
               '<link href="/templates/shaper_helix3/css/template.css">'
               '<script src="/components/com_k2/js/k2.js"></script>'
               '<script src="/media/system/js/core.js"></script>'
               '<a href="/index.php?option=com_content&view=article">x</a>'
               '<link href="/modules/mod_menu/tmpl/x.css"><link href="/modules/mod_djimageslider/a.css">'
               '<script src="/plugins/system/jcemediabox/js/a.js"></script>'
               '<script src="/plugins/system/cache/x.js"></script></head></html>')
K2_MANIFEST = ('<?xml version="1.0"?><extension type="component" method="upgrade"><name>K2</name>'
               '<version>2.10.3</version></extension>')
LISTING = "<html><head><title>Index of /logs</title></head><body><a>Parent Directory</a></body></html>"


def _probe(pages):
    requested = []
    scanner = PlatformProbeScanner(BASE)
    scanner._get = _router(pages, requested)
    return scanner.scan(), requested


def test_joomla_extensions_with_manifest_versions():
    exts = joomla_extensions_from_html(JOOMLA_HOME)
    names = {(e["type"], e["name"]) for e in exts}
    assert names == {("component", "com_k2"), ("module", "mod_djimageslider"), ("plugin", "system/jcemediabox"),
                     ("template", "shaper_helix3")}
    findings, _ = _probe({"/": _Resp(text=JOOMLA_HOME),
                          "/administrator/components/com_k2/k2.xml": _Resp(text=K2_MANIFEST)})
    f = next(f for f in findings if f.title.startswith("Joomla Extensions Identified"))
    assert f.title == "Joomla Extensions Identified (4)" and f.severity == Severity.INFO
    k2 = next(e for e in f.raw_data["extensions"] if e["name"] == "com_k2")
    assert k2["version"] == "2.10.3" and k2["source"] == "/administrator/components/com_k2/k2.xml"


def test_joomla_api_user_list_keeps_usernames_not_emails():
    users = {"data": [{"type": "users", "attributes": {"username": "admin", "email": "boss@example.it"}},
                      {"type": "users", "attributes": {"username": "editor", "email": "ed@example.it"}}]}
    findings, _ = _probe({"/": _Resp(text=JOOMLA_HOME),
                          "/api/index.php/v1/users?public=true": _Resp(data=users)})
    f = next(f for f in findings if "User Accounts" in f.title)
    assert f.severity == Severity.HIGH and f.cve_id == "CVE-2023-23752"
    assert f.raw_data["usernames"] == ["admin", "editor"]
    assert "@example.it" not in json.dumps([f.description, f.raw_data])


def test_joomla_leftovers_registration_and_listing():
    findings, _ = _probe({
        "/": _Resp(text=JOOMLA_HOME),
        "/installation/index.php": _Resp(text="<title>Joomla! Web Installer</title><form id='adminForm'>"),
        "/kickstart.php": _Resp(text="<title>Akeeba Kickstart Professional 7.1</title>"),
        "/index.php?option=com_users&view=registration": _Resp(
            text='<form id="member-registration"><input name="jform[email1]"></form>'),
        "/logs/": _Resp(text=LISTING),
        "/images/": _Resp(text=LISTING.replace("/logs", "/images")),
    })
    by_title = {f.title: f for f in findings}
    assert by_title["Joomla Installation Directory Present (/installation/)"].severity == Severity.CRITICAL
    assert by_title["Akeeba Kickstart Restore Script Exposed (/kickstart.php)"].severity == Severity.CRITICAL
    assert by_title["Joomla User Registration Open"].severity == Severity.LOW
    listing = by_title["Joomla Directory Listing Enabled"]
    assert listing.severity == Severity.HIGH  # /logs/ is a sensitive folder
    assert listing.raw_data["urls"] == [f"{BASE}/logs/", f"{BASE}/images/"]


def test_joomla_soft_404_site_has_no_new_findings():
    # Every path answers 200 with the homepage.
    home = _Resp(text=JOOMLA_HOME)

    def get(url, **kw):
        return home
    scanner = PlatformProbeScanner(BASE)
    scanner._get = get
    titles = [f.title for f in scanner.scan()]
    assert titles == ["Joomla Extensions Identified (4)"]


# ---------------------------------------------------------------------------
# Magento
# ---------------------------------------------------------------------------

M2_HOME = ('<script type="text/x-magento-init">{}</script>'
           '<link href="/static/version1712/frontend/Smartwave/porto/it_IT/css/styles-m.css">'
           '<script src="/static/version1712/frontend/Smartwave/porto/it_IT/Amasty_Xsearch/js/a.js"></script>'
           '<script src="/static/version1712/frontend/Smartwave/porto/it_IT/Magento_Catalog/js/b.js"></script>')
COMPOSER_LOCK = json.dumps({"packages": [
    {"name": "magento/framework", "version": "103.0.7"},
    {"name": "magento/product-community-edition", "version": "2.4.7-p3"}]}, indent=4)


def test_magento_exact_version_from_composer_lock():
    assert magento_version_from_composer(COMPOSER_LOCK) == "2.4.7-p3"
    assert magento_version_from_composer('{"require": {"magento/product-community-edition": "2.4.6-p5"}}') \
        == "2.4.6-p5"
    assert magento_version_from_composer('{"require": {"magento/product-community-edition": "^2.4"}}') is None
    findings, requested = _probe({"/": _Resp(text=M2_HOME), "/composer.lock": _Resp(text=COMPOSER_LOCK)})
    version = next(f for f in findings if f.title.startswith("Magento Version"))
    assert version.title == "Magento Version Identified: 2.4.7-p3" and version.raw_data["exact_version"] is True
    assert "/magento_version" not in requested and "/RELEASE_NOTES.txt" not in requested


def test_magento_installer_setup_logs_api_and_listing():
    log = "[2024-05-02 10:11:12] main.CRITICAL: Exception: SQLSTATE[HY000] {\"exception\":\"x\"} []\n"
    findings, _ = _probe({
        "/": _Resp(text=M2_HOME),
        "/setup/": _Resp(text='<html ng-app="magento"><button>Agree and Setup Magento</button></html>'),
        "/var/log/exception.log": _Resp(text=log),
        "/rest/V1/products?searchCriteria[pageSize]=1": _Resp(data={"items": [{"sku": "a"}], "total_count": 900}),
        "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D": _Resp(
            data={"data": {"__schema": {"queryType": {"name": "Query"}}}}),
        "/var/backups/": _Resp(text=LISTING.replace("/logs", "/var/backups")),
    })
    by_title = {f.title: f for f in findings}
    assert by_title["Magento Installer Exposed (/setup/)"].severity == Severity.CRITICAL
    logs = by_title["Magento Log Files Exposed"]
    assert logs.severity == Severity.HIGH and "SQLSTATE" not in json.dumps([logs.description, logs.raw_data])
    assert by_title["Magento Web API Allows Anonymous Access"].severity == Severity.MEDIUM
    assert by_title["Magento GraphQL Introspection Enabled"].severity == Severity.LOW
    assert by_title["Magento Directory Listing Enabled"].severity == Severity.HIGH
    mods = by_title["Magento Modules and Themes Identified (2)"].raw_data["extensions"]
    assert {(e["type"], e["name"]) for e in mods} == {("theme", "Smartwave/porto"), ("module", "Amasty_Xsearch")}


def test_magento_setup_tool_of_an_installed_store_is_medium():
    findings, _ = _probe({"/": _Resp(text=M2_HOME),
                          "/setup/": _Resp(text='<html ng-app="magento"><h1>Magento Setup</h1>Sign in</html>')})
    f = next(f for f in findings if "/setup/" in f.title)
    assert f.title == "Magento Setup Tool Reachable (/setup/)" and f.severity == Severity.MEDIUM


def test_parsers():
    assert extension_version_from_manifest(K2_MANIFEST) == "2.10.3"
    assert extension_version_from_manifest("<html><version>1.0</version></html>") is None
    assert is_magento_log("2015-03-01T10:00:00+00:00 ERR (3): Warning: x")
    assert not is_magento_log("<html>[2024-05-02] home</html>")
    assert joomla_api_usernames("not json") == []
    assert magento_extensions_from_html('<link href="/skin/frontend/rwd/default/x.css">') == []
    assert magento_extensions_from_html('<link href="/skin/frontend/ultimo/default/x.css">') == \
        [{"type": "theme", "name": "ultimo/default"}]


# ---------------------------------------------------------------------------
# Inventory, action plan, reports
# ---------------------------------------------------------------------------

def _joomla_scan():
    techs = [{"name": "Joomla", "version": "3.10.12", "category": "cms", "category_label": "CMS",
              "evidence": ["meta generator"]},
             {"name": "PHP", "version": "5.6.40", "category": "language", "category_label": "Language",
              "evidence": ["X-Powered-By header"]}]
    findings = [
        Finding(category="information_disclosure", title="Technologies Identified: Joomla 3.10.12, PHP 5.6.40",
                description="x", severity=Severity.INFO, confidence=0.9, remediation="-",
                raw_data={"technologies": techs}),
        Finding(category="information_disclosure", title="Joomla Extensions Identified (1)", description="x",
                severity=Severity.INFO, confidence=0.85, remediation="-",
                raw_data={"platform": "Joomla", "extensions": [
                    {"type": "component", "name": "com_k2", "version": "2.10.3", "source": "k2.xml"}]}),
        Finding(category="configuration", title="End-of-Life Software: Joomla 3.x", description="x",
                severity=Severity.MEDIUM, confidence=0.9, remediation="-", raw_data={}),
        Finding(category="exposure", title="TimThumb Script Exposed (2.8.14)", description="x",
                severity=Severity.LOW, confidence=0.9, remediation="-", raw_data={}),
        Finding(category="core", title="CVE-2023-23752 in Joomla core", description="x",
                severity=Severity.MEDIUM, confidence=0.9, remediation="-",
                raw_data={"cve": "CVE-2023-23752", "vulnerability_id": "nvd:joomla:CVE-2023-23752",
                          "software_type": "core", "slug": "joomla", "patched_version": "4.2.8"}),
    ]
    scan = ScanResult(target_url=BASE, status=ScanStatus.COMPLETED, findings=findings)
    scan.is_wordpress = False
    scan.technologies = json.dumps(techs)
    return scan


def test_inventory_rows_include_platform_cves_and_extensions():
    scan = _joomla_scan()
    inv = software_inventory(scan)
    assert inv["platform"]["name"] == "Joomla"
    assert [v["id"] for v in inv["platform"]["vulns"]] == ["CVE-2023-23752"]
    rows = technology_rows(inv)
    assert [r["name"] for r in rows] == ["Joomla", "PHP", "com_k2"]
    assert rows[2]["kind"] == "Joomla component" and rows[2]["version"] == "2.10.3"
    assert technology_stack(inv)["text"].startswith("Joomla 3.10.12 (CMS, end of life since")
    assert "1 known vulnerability" in technology_stack(inv)["text"]


def test_end_of_life_and_timthumb_are_software_updates_in_the_action_plan():
    groups = {g["key"]: [f.title for f in g["findings"]] for g in findings_by_priority(_joomla_scan().findings)}
    assert "End-of-Life Software: Joomla 3.x" in groups["software"]
    assert "TimThumb Script Exposed (2.8.14)" in groups["software"]


def test_reports_show_the_platform_and_its_extensions():
    import io

    import openpyxl

    from reports.generator import generate_excel_report, generate_html_report, generate_pdf_report

    scan = _joomla_scan()
    html = generate_html_report(scan)
    assert "Platform and technologies" in html and "com_k2" in html and "CVE-2023-23752" in html
    assert "Joomla 3.10.12 (CMS" in html
    assert generate_pdf_report(scan)[:4] == b"%PDF"
    wb = openpyxl.load_workbook(io.BytesIO(generate_excel_report(scan)))
    cells = [str(c.value) for row in wb["Software"].iter_rows() for c in row if c.value]
    assert "com_k2" in cells and "Joomla" in cells and "WordPress core" not in cells
    summary = [str(c.value) for row in wb.worksheets[0].iter_rows() for c in row if c.value]
    assert "Not WordPress (Joomla 3.10.12)" in summary


def test_scan_page_shows_extensions_and_platform_cves(client_for):
    from core import repository
    from tests.test_scan_coverage_false_green import _tenant_asset

    tenant, asset = _tenant_asset()
    scan = _joomla_scan()
    scan.tenant_id, scan.asset_id = tenant, asset.id
    repository.save_scan(scan)
    repository.process_scan_findings(scan.id, tenant, asset.id, list(scan.findings))
    body = client_for(tenant).get(f"/scan/{scan.id}").get_data(as_text=True)
    assert "com_k2" in body and "Joomla component" in body and "CVE-2023-23752" in body
