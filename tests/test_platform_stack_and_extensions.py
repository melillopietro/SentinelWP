"""Drupal, Ghost, PrestaShop and Shopify probes; Joomla / Drupal / PrestaShop /
Magento extension CVEs from NVD; the "Technology stack" fact. No network.
"""
import json
from unittest.mock import patch

from core.models import Finding, ScanResult, ScanStatus, Severity
from core.presentation import scan_summary, software_inventory, technology_stack
from core.vulnerability_intelligence.nvd_cpe_client import (
    extension_lookup_slugs, extension_records_from_cve, record_from_cve,
)
from core.vulnerability_intelligence.version_matcher import is_version_affected
from scanners.platform_probe_scanner import PlatformProbeScanner, platform_extensions
from scanners.platform_probes_extra import (
    drupal_extension_version, drupal_extensions_from_html, drupal_version_from_changelog,
    prestashop_module_version, prestashop_version_from_changelog, shopify_extensions_from_html,
)
from scanners.technology_fingerprint import Page, identify, platform
from scanners.technology_scanner import TechnologyScanner
from tests.test_scan_coverage_false_green import client_for  # noqa: F401, F811  (fixture)

BASE = "https://www.example.it"
SECRET = "Sup3r-S3cret"


class _Resp:
    def __init__(self, status=200, text="", headers=None, data=None):
        self.status_code = status
        self.text = text if data is None else json.dumps(data)
        self.headers = headers or {}
        self.cookies = []

    def __bool__(self):
        return self.status_code < 400


def _probe(pages, headers=None):
    requested = []
    scanner = PlatformProbeScanner(BASE)

    def get(url, **kw):
        path = url.replace(BASE, "") or "/"
        requested.append(path)
        resp = pages.get(path, _Resp(404, "<title>404 Not Found</title>"))
        if path == "/" and headers:
            resp.headers = headers
        return resp
    scanner._get = get
    return {f.title: f for f in scanner.scan()}, requested


def _cve(cve_id, matches, desc="Issue."):
    return {"cve": {"id": cve_id, "vulnStatus": "Analyzed", "published": "2024-01-01", "lastModified": "2024-01-02",
                    "descriptions": [{"lang": "en", "value": desc}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": matches}]}]}}


def _m(criteria, **bounds):
    return {"vulnerable": True, "criteria": criteria, **bounds}


# ---------------------------------------------------------------------------
# Passive signatures
# ---------------------------------------------------------------------------

def test_drupal_by_its_1978_expires_header_and_x_generator():
    page = Page.build({"Expires": "Sun, 19 Nov 1978 05:00:00 GMT", "X-Generator": "Drupal 10 (https://www.drupal.org)"},
                      [], "<html></html>")
    main = platform(identify(page))
    assert main["name"] == "Drupal" and main["version"] == "10"


def test_shopify_and_ghost_headers():
    assert platform(identify(Page.build({"X-ShopId": "123", "X-Sorting-Hat-PodId": "4"}, [], "")))["name"] == "Shopify"
    ghost = Page.build({"X-Ghost-Cache-Status": "HIT"}, [], '<script src="/public/cards.min.js"></script>')
    assert platform(identify(ghost))["name"] == "Ghost"


def test_passive_scan_lists_extensions_without_extra_requests():
    html = ('<meta name="generator" content="Joomla! - Open Source Content Management" />'
            '<script src="/components/com_k2/js/k2.js"></script><script src="/media/system/js/core.js"></script>')
    calls = []
    scanner = TechnologyScanner(BASE)

    def get(url, **kw):
        calls.append(url)
        return _Resp(text=html)
    scanner._get = get
    tech = next(f for f in scanner.scan() if f.title.startswith("Technologies Identified"))
    assert len(calls) == 1
    assert tech.raw_data["extensions"] == [{"type": "component", "name": "com_k2", "platform": "Joomla",
                                            "version": None, "source": "homepage"}]


def test_probe_version_wins_over_the_passive_entry():
    passive = Finding(category="information_disclosure", title="Technologies Identified: Joomla", description="",
                      severity=Severity.INFO, confidence=1, remediation="",
                      raw_data={"platform": "Joomla", "extensions": [
                          {"type": "component", "name": "com_k2", "platform": "Joomla", "version": None}]})
    probed = Finding(category="information_disclosure", title="Joomla Extensions Identified (1)", description="",
                     severity=Severity.INFO, confidence=1, remediation="",
                     raw_data={"platform": "Joomla", "extensions": [
                         {"type": "component", "name": "com_k2", "platform": "Joomla", "version": "2.10.3"}]})
    assert [e["version"] for e in platform_extensions([passive, probed])] == ["2.10.3"]


# ---------------------------------------------------------------------------
# Drupal
# ---------------------------------------------------------------------------

DRUPAL_HOME = ('<html><head><meta name="Generator" content="Drupal 7 (http://drupal.org)" />'
               '<script src="/misc/drupal.js"></script>'
               '<link href="/sites/all/modules/contrib/webform/css/webform.css">'
               '<link href="/sites/all/modules/custom/mysite/x.css">'
               '<link href="/sites/all/themes/corporate/style.css"></head></html>')


def test_drupal_version_modules_users_and_installer():
    findings, _ = _probe({
        "/": _Resp(text=DRUPAL_HOME),
        "/CHANGELOG.txt": _Resp(text="\nDrupal 7.98, 2023-06-07\n-----------------------\n- Fixed..."),
        "/sites/all/modules/webform/webform.info": _Resp(404),
        "/sites/all/modules/contrib/webform/webform.info": _Resp(
            text='name = Webform\ncore = 7.x\nversion = "7.x-4.24"\n'),
        "/user/1": _Resp(301, headers={"Location": f"{BASE}/users/admin"}),
        "/jsonapi/user/user": _Resp(data={"data": [{"attributes": {"name": "editor", "mail": "e@example.it"}}]}),
    })
    assert findings["Drupal Version Identified: 7.98"].raw_data["exact_version"] is True
    users = findings["Drupal User Enumeration"]
    assert users.severity == Severity.MEDIUM and users.raw_data["usernames"] == ["editor", "admin"]
    assert "e@example.it" not in json.dumps([users.description, users.raw_data])
    mods = findings["Drupal Modules and Themes Identified (2)"].raw_data["extensions"]
    webform = next(e for e in mods if e["name"] == "webform")
    assert webform["version"] == "4.24" and {e["name"] for e in mods} == {"webform", "corporate"}


def test_drupal_parsers():
    assert drupal_version_from_changelog("Drupal 8.9.20, 2021-11-17\n") == "8.9.20"
    assert drupal_extension_version("name: Pathauto\ntype: module\nversion: '8.x-1.12'\n") == "1.12"
    assert drupal_extension_version("version: 2.1.3\ncore_version_requirement: ^9\nname: X") == "2.1.3"
    assert drupal_extension_version("<html>version: 1.0</html>") is None
    html = '<script src="/core/modules/system/js/a.js"></script><link href="/modules/contrib/admin_toolbar/x.css">'
    assert drupal_extensions_from_html(html) == [{"type": "module", "name": "admin_toolbar"}]


# ---------------------------------------------------------------------------
# Ghost, PrestaShop, Shopify
# ---------------------------------------------------------------------------

def test_ghost_version_staff_and_admin():
    sitemap = (f'<?xml version="1.0"?><urlset><url><loc>{BASE}/author/mario/</loc></url>'
               f"<url><loc>{BASE}/author/lucia/</loc></url></urlset>")
    findings, _ = _probe({
        "/": _Resp(text='<meta name="generator" content="Ghost 5.82"><script src="/public/cards.min.js">'),
        "/ghost/api/admin/site/": _Resp(data={"site": {"title": "Blog", "version": "5.82"}}),
        "/sitemap-authors.xml": _Resp(text=sitemap),
        "/ghost/": _Resp(text="<title>Ghost Admin</title>"),
    })
    version = findings["Ghost Version Identified: 5.82"]
    assert version.raw_data["exact_version"] is False   # major.minor: no CVE match
    assert findings["Ghost Staff Listed in Author Sitemap"].raw_data["usernames"] == ["mario", "lucia"]
    assert "Ghost Admin Login Publicly Accessible" in findings


PS_HOME = ('<script>var prestashop = {"currency":{}};</script>'
           '<link href="/themes/warehouse/assets/css/theme.css"><script src="/modules/ps_shoppingcart/a.js"></script>'
           '<script src="/modules/revsliderprestashop/js/rs.js"></script>')


def test_prestashop_version_modules_config_installer_and_admin():
    findings, _ = _probe({
        "/": _Resp(text=PS_HOME),
        "/docs/CHANGELOG.txt": _Resp(text="PrestaShop changelog\n####\n# v1.7.8.10 - (2023-07-05)\n"),
        "/modules/revsliderprestashop/config.xml": _Resp(
            text="<?xml version='1.0'?><module><name>revsliderprestashop</name>"
                 "<version><![CDATA[5.4.8]]></version></module>"),
        "/install/index.php": _Resp(text="<title>PrestaShop Installation Assistant</title>"),
        "/app/config/parameters.php~": _Resp(
            text=f"<?php return array('parameters' => array('database_user' => 'ps', "
                 f"'database_password' => '{SECRET}', 'secret' => 'abc'));"),
        "/admin123/": _Resp(text='<form id="login_form"><input name="passwd"></form> PrestaShop'),
    })
    assert findings["PrestaShop Version Identified: 1.7.8.10"].raw_data["exact_version"] is True
    assert findings["PrestaShop Installer Present (/install/)"].severity == Severity.CRITICAL
    leak = findings["PrestaShop Configuration File Exposed"]
    assert leak.severity == Severity.CRITICAL and "database_password" in leak.raw_data["exposed_keys"]
    assert SECRET not in json.dumps([leak.description, leak.raw_data])
    assert "PrestaShop Admin Login Publicly Accessible" in findings
    mods = findings["PrestaShop Modules and Themes Identified (3)"].raw_data["extensions"]
    assert next(e for e in mods if e["name"] == "revsliderprestashop")["version"] == "5.4.8"


def test_prestashop_parsers():
    assert prestashop_version_from_changelog("# v1.6.1.24 - (2019-01-01)\nPrestaShop") == "1.6.1.24"
    assert prestashop_version_from_changelog("# v1.6.1.24 - (2019-01-01)") is None   # not PrestaShop's
    assert prestashop_module_version("<html><version>1.0</version></html>") is None


SHOPIFY_HOME = ('<script>Shopify.theme = {"name":"Dawn","id":1234,"role":"main"};</script>'
                '<script>(function() { function asyncLoad() { var urls = ['
                '"https:\\/\\/static.klaviyo.com\\/onsite\\/js\\/klaviyo.js?company_id=X",'
                '"https:\\/\\/cdn.shopify.com\\/extensions\\/a.js"]; for (var i = 0; i < urls.length; i++) {}}})();'
                '</script><link href="https://cdn.shopify.com/s/files/1/x.css">')


def test_shopify_theme_apps_and_catalog():
    assert shopify_extensions_from_html(SHOPIFY_HOME) == [{"type": "theme", "name": "Dawn"},
                                                          {"type": "app", "name": "static.klaviyo.com"}]
    findings, requested = _probe({"/": _Resp(text=SHOPIFY_HOME),
                                  "/products.json?limit=1": _Resp(data={"products": [{"id": 1}]})})
    assert findings["Shopify Product Catalog JSON Public"].severity == Severity.INFO
    assert "Shopify Theme and Apps Identified (2)" in findings
    assert requested == ["/", "/products.json?limit=1"]   # SaaS: no server-file probes


def test_magento_modules_from_requirejs_config_and_rest_schema():
    home = ('<script type="text/x-magento-init">{}</script>'
            '<link href="/static/version17/frontend/Acme/shop/it_IT/css/a.css">')
    findings, _ = _probe({
        "/": _Resp(text=home),
        "/static/version17/frontend/Acme/shop/it_IT/requirejs-config.js": _Resp(
            text="(function(require){ var config = {map: {'*': {a: 'Amasty_Xsearch/js/x', "
                 "b: 'Magento_Catalog/js/c', c: 'Mageplaza_Blog/js/d'}}}; require.config(config); })(require);"),
        "/rest/default/schema": _Resp(data={"swagger": "2.0", "paths": {"/V1/a": {}, "/V1/b": {}}}),
    })
    mods = {e["name"] for e in findings["Magento Modules and Themes Identified (3)"].raw_data["extensions"]}
    assert mods == {"Acme/shop", "Amasty_Xsearch", "Mageplaza_Blog"}
    assert findings["Magento REST API Schema Public"].raw_data["endpoint_count"] == 2


def test_joomla_readme_gives_the_version_when_manifests_are_blocked():
    home = '<meta name="generator" content="Joomla! - Open Source Content Management" />'
    findings, _ = _probe({"/": _Resp(text=home), "/README.txt": _Resp(
        text="1- What is this?\n\t* This is a Joomla! installation/upgrade package to version 3.10.11\n")})
    assert findings["Joomla Version Identified: 3.10.11"].raw_data["exact_version"] is True


# ---------------------------------------------------------------------------
# Extension and core CVEs from NVD
# ---------------------------------------------------------------------------

def test_joomla_extension_record_is_found_by_component_and_product_name():
    item = _cve("CVE-2019-19576", [_m("cpe:2.3:a:getk2:k2:*:*:*:*:*:joomla\\!:*:*", versionEndIncluding="2.10.1")],
                desc="class.upload.php in the K2 extension (com_k2) for Joomla allows file upload.")
    rec = extension_records_from_cve(item, "joomla")
    assert {s["slug"] for s in rec["software"]} == {"joomla:product:k2", "joomla:com_k2"}
    assert all(s["type"] == "extension" for s in rec["software"])
    assert "joomla:com_k2" in extension_lookup_slugs("joomla", {"type": "component", "name": "com_k2"})
    rng = rec["software"][0]["affected_ranges"][0]
    assert is_version_affected("2.10.0", rng).status == "affected"
    assert is_version_affected("2.10.3", rng).status == "not_affected"


def test_joomla_core_cve_is_not_an_extension_record():
    item = _cve("CVE-2023-23752", [_m("cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*", versionEndExcluding="4.2.8")],
                desc="An issue in Joomla! 4.0.0 through 4.2.7 (com_config).")
    assert extension_records_from_cve(item, "joomla") is None


def test_unanalysed_joomla_component_cve_is_kept_without_a_range():
    item = {"cve": {"id": "CVE-2010-1234", "vulnStatus": "Deferred",
                    "descriptions": [{"lang": "en", "value": "SQL injection in the JE Messenger (com_jemessenger) "
                                                             "component for Joomla!"}]}}
    rec = extension_records_from_cve(item, "joomla")
    assert [(s["slug"], s["affected_ranges"]) for s in rec["software"]] == [("joomla:com_jemessenger", [])]


def test_drupal_module_versions_drop_the_core_prefix():
    item = _cve("CVE-2022-1111", [_m("cpe:2.3:a:webform_project:webform:*:*:*:*:*:drupal:*:*",
                                     versionStartIncluding="7.x-4.0", versionEndExcluding="7.x-4.25")])
    rec = extension_records_from_cve(item, "drupal")
    (sw,) = rec["software"]
    assert sw["slug"] == "drupal:product:webform" == extension_lookup_slugs("drupal", {"name": "webform"})[0]
    assert sw["affected_ranges"][0]["to_version"] == "4.25"


def test_ghost_wordpress_plugin_cves_are_not_ghost_cms_cves():
    item = _cve("CVE-2021-0001", [_m("cpe:2.3:a:ghost:ghost:*:*:*:*:*:wordpress:*:*", versionEndExcluding="1.2")])
    assert record_from_cve(item, "ghost") is None
    item = _cve("CVE-2023-0002", [_m("cpe:2.3:a:ghost:ghost:*:*:*:*:*:node.js:*:*", versionEndExcluding="5.42.1")])
    assert record_from_cve(item, "ghost")["software"][0]["slug"] == "ghost"


def test_extension_cves_reach_the_pipeline_and_the_inventory():
    from core.scan_pipeline import apply_vulnerability_intelligence

    probe = Finding(category="information_disclosure", title="Joomla Extensions Identified (1)", description="",
                    severity=Severity.INFO, confidence=1, remediation="",
                    raw_data={"platform": "Joomla", "extensions": [
                        {"type": "component", "name": "com_k2", "platform": "Joomla", "version": "2.10.0",
                         "source": "k2.xml"}]})
    record = extension_records_from_cve(
        _cve("CVE-2019-19576", [_m("cpe:2.3:a:getk2:k2:*:*:*:*:*:joomla\\!:*:*", versionEndIncluding="2.10.1")],
             desc="K2 (com_k2) for Joomla."), "joomla")

    def for_slug(slug, kind):
        if kind == "extension" and slug in {s["slug"] for s in record["software"]}:
            sw = next(s for s in record["software"] if s["slug"] == slug)
            return [{"id": 1, "cve": record["cve"], "cvss_score": 7.5, "source": "nvd", "title": record["title"],
                     "affected_ranges": sw["affected_ranges"], "patched_versions_json": "[]"}]
        return []

    with patch("core.vulnerability_intelligence.service.vuln_repo.get_vulnerabilities_for_slug", side_effect=for_slug), \
            patch("core.vulnerability_intelligence.service.vuln_repo.get_kev_status", return_value=None):
        findings = apply_vulnerability_intelligence([probe], "scan-1", None)
    vuln = next(f for f in findings if f.cve_id == "CVE-2019-19576")
    assert vuln.title.startswith("Vulnerability: CVE-2019-19576 — com_k2 2.10.0")
    assert vuln.raw_data["software_type"] == "extension"
    scan = ScanResult(target_url=BASE, status=ScanStatus.COMPLETED, findings=findings)
    scan.is_wordpress = False
    ext = software_inventory(scan)["extensions"][0]
    assert [v["id"] for v in ext["vulns"]] == ["CVE-2019-19576"]


# ---------------------------------------------------------------------------
# Technology stack fact
# ---------------------------------------------------------------------------

def _scan(techs, findings=(), wp=False):
    scan = ScanResult(target_url=BASE, status=ScanStatus.COMPLETED, findings=list(findings))
    scan.is_wordpress = wp
    scan.technologies = json.dumps(techs)
    return scan


def test_stack_names_the_platform_and_everything_under_it():
    techs = [{"name": "Joomla", "version": "3.10.11", "category": "cms", "category_label": "CMS", "evidence": ["x"]},
             {"name": "PHP", "version": "5.6.40", "category": "language", "category_label": "Language",
              "evidence": ["x"]},
             {"name": "Apache", "category": "web_server", "category_label": "Web server", "evidence": ["x"]}]
    stack = scan_summary(_scan(techs))["stack"]
    assert stack["main"] == "Joomla 3.10.11" and stack["wordpress"] is False
    assert stack["notes"][0] == "CMS" and any(n.startswith("end of life since") for n in stack["notes"])
    assert stack["others"] == ["PHP 5.6.40 (end of life)", "Apache"]
    assert stack["text"].startswith("Joomla 3.10.11 (CMS, end of life since 2023-08) · PHP 5.6.40 (end of life)")


def test_stack_of_a_wordpress_site_and_an_unknown_one():
    techs = [{"name": "WordPress", "version": "6.7.12", "category": "cms", "category_label": "CMS", "evidence": []},
             {"name": "nginx", "category": "web_server", "category_label": "Web server", "evidence": []}]
    scan = _scan(techs, wp=True)
    scan.wp_version = "6.7.12"
    stack = technology_stack(software_inventory(scan))
    assert stack["main"] == "WordPress 6.7.12" and stack["others"] == ["nginx"] and stack["wordpress"] is True
    assert technology_stack(software_inventory(_scan([])))["text"] == "Not WordPress (platform not identified)"
    assert technology_stack({}, "unreachable")["text"] == "unknown (target unreachable)"


def test_a_shop_with_a_wordpress_blog_in_a_subdirectory_shows_both_platforms():
    techs = [{"name": "Magento", "version": "1.x", "category": "ecommerce", "category_label": "E-commerce",
              "evidence": ["page HTML: Mage.Cookies"]},
             {"name": "Cloudflare", "category": "cdn", "category_label": "CDN", "evidence": ["cf-ray"]}]
    detected = Finding(category="information_disclosure", title="WordPress CMS Detected", description="",
                       severity=Severity.INFO, confidence=1, remediation="",
                       raw_data={"is_wordpress": True, "version": "6.7.12", "base_url": f"{BASE}/blog"})
    scan = _scan(techs, [detected], wp=True)
    scan.wp_version = "6.7.12"
    inv = software_inventory(scan)
    assert inv["wordpress"]["path"] == "/blog/" and inv["platform"]["name"] == "Magento"
    stack = technology_stack(inv)
    assert stack["main"] == "Magento 1.x" and stack["others"][0] == "WordPress 6.7.12 at /blog/"
    assert stack["text"].startswith("Magento 1.x (E-commerce, end of life since 2020-06) · WordPress 6.7.12 at /blog/")
    from core.presentation import report_title
    assert report_title(inv) == "Website Security Assessment"
    # WordPress at the site root: no path, WordPress is the site.
    root = Finding(category="information_disclosure", title="WordPress CMS Detected", description="",
                   severity=Severity.INFO, confidence=1, remediation="", raw_data={"base_url": BASE})
    wp_scan = _scan([{"name": "WordPress", "version": "6.7.12", "category": "cms", "category_label": "CMS",
                      "evidence": []}], [root], wp=True)
    wp_scan.wp_version = "6.7.12"
    assert software_inventory(wp_scan)["wordpress"]["path"] is None
    assert report_title(software_inventory(wp_scan)) == "WordPress Security Assessment"


def test_csv_export_lists_the_stack_and_the_platform_extensions(client_for):
    import csv
    import io
    techs = [{"name": "Joomla", "version": "3.10.11", "category": "cms", "category_label": "CMS", "evidence": ["x"]}]
    probe = Finding(category="information_disclosure", title="Joomla Extensions Identified (1)", description="",
                    severity=Severity.INFO,
                    raw_data={"platform": "Joomla", "extensions": [
                        {"type": "component", "name": "com_k2", "platform": "Joomla", "version": "2.10.3"}]})
    scan = _scan(techs, [probe])
    with patch("routes.scans.repository.list_scans", return_value=[scan]), \
            patch("routes.scans.repository.get_findings_for_scan", return_value=[probe]):
        resp = client_for("default-tenant").get("/scans/export/csv")
    assert resp.status_code == 200
    row = next(csv.DictReader(io.StringIO(resp.data.decode("utf-8-sig"))))
    assert row["Technology Stack"].startswith("Joomla 3.10.11 (CMS")
    assert row["WordPress Version"] == "Not WordPress (Joomla 3.10.11)"
    assert row["Detected Plugins"] == "com_k2 2.10.3"


def test_joomla_core_list_is_shared_by_scanner_and_nvd():
    from core.joomla_core import is_core_token
    from scanners.platform_probe_scanner import joomla_extensions_from_html
    assert is_core_token("com_content") and is_core_token("mod_articles_latest") and is_core_token("plg_system_cache")
    assert not is_core_token("com_k2") and not is_core_token("mod_roknavmenu") and not is_core_token("plg_system_jce")
    html = '<a href="index.php?option=com_installer"></a><a href="index.php?option=com_k2"></a>'
    assert joomla_extensions_from_html(html) == [{"type": "component", "name": "com_k2"}]
