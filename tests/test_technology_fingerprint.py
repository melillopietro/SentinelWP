"""Technology fingerprinting of sites that are not WordPress (and of the
stack under those that are). No network: pages are built in the test, from
the markers of two real sites (a Magento 1 shop behind Cloudflare, a Joomla 3
site on PHP 5.6).
"""
import json
from datetime import date
from types import SimpleNamespace

from core.models import Finding, ScanResult, ScanStatus, Severity
from core.presentation import platform_label, scan_summary, software_inventory, wordpress_status
from core.scan_pipeline import finalize_scan_findings
from scanners.technology_fingerprint import Page, end_of_life, identify, label, platform
from scanners.technology_scanner import TechnologyScanner
from tests.test_scan_coverage_false_green import client_for  # noqa: F401, F811  (fixture)

MAGENTO1_HTML = """<!DOCTYPE html><html lang="it" id="top" class="no-js"><head>
<title>Shop</title>
<link rel="icon" href="https://shop.example.it/media/favicon/default/favicon.ico" />
<script>var BLANK_URL = 'https://shop.example.it/js/blank.html';</script>
<link rel="stylesheet" href="https://shop.example.it/skin/frontend/shop/default/css/styles.css" />
<script>Mage.Cookies.path = '/'; Mage.Cookies.domain = '.shop.example.it';</script>
<img src="https://shop.example.it/media/catalog/product/image/x.jpg">
</head><body></body></html>"""

JOOMLA3_HTML = """<!DOCTYPE html><html><head>
<meta name="generator" content="Joomla! - Open Source Content Management" />
<script type="application/json" class="joomla-script-options new">{}</script>
<script src="/media/jui/js/jquery.min.js?7ea7"></script>
<script src="/media/system/js/core.js?7ea7"></script>
<script src="/media/system/js/caption.js?7ea7"></script>
<link href="/templates/ts_ybiz/css/template.css" rel="stylesheet" />
<script src="/modules/mod_roknavmenu/themes/default/js/rokmediaqueries.js"></script>
</head><body></body></html>"""

WORDPRESS_HTML = """<html><head><meta name="generator" content="WordPress 6.7.12" />
<link rel="stylesheet" href="https://wp.example.org/wp-content/themes/x/style.css" />
<script src="https://wp.example.org/wp-includes/js/jquery/jquery.min.js"></script></head></html>"""

TODAY = date(2026, 12, 16)


def _names(techs):
    return [t["name"] for t in techs]


def _by_name(techs, name):
    return next(t for t in techs if t["name"] == name)


# ---------------------------------------------------------------------------
# Fingerprints
# ---------------------------------------------------------------------------

def test_magento_1_behind_cloudflare():
    page = Page.build({"Server": "cloudflare", "CF-RAY": "a6b0-MXP"}, ["om_frontend"], MAGENTO1_HTML)
    techs = identify(page)
    assert _names(techs) == ["Magento", "Cloudflare"]
    magento = _by_name(techs, "Magento")
    assert magento["version"] == "1.x" and magento["category"] == "ecommerce"
    assert label(platform(techs)) == "Magento 1.x"


def test_joomla_3_on_php_5_6_and_apache():
    page = Page.build({"Server": "Apache", "X-Powered-By": "PHP/5.6.40"},
                      ["395dbbbdbcc0165039073b08713da089"], JOOMLA3_HTML)
    techs = identify(page)
    assert _names(techs) == ["Joomla", "PHP", "Apache"]
    assert _by_name(techs, "Joomla")["version"] == "3.x"
    assert _by_name(techs, "PHP")["version"] == "5.6.40"
    assert label(platform(techs)) == "Joomla 3.x"


def test_joomla_4_is_not_taken_for_joomla_3():
    html = JOOMLA3_HTML.replace("/media/jui/js/", "/media/vendor/jquery/js/")
    joomla = _by_name(identify(Page.build({}, [], html)), "Joomla")
    assert joomla["version"] == "4.x+"


def test_a_substring_alone_is_not_a_fingerprint():
    # "mage/" in "image/", a .php link and a session cookie: no Magento, and
    # PHP only once the evidence adds up.
    html = '<img src="/media/image/a.png"><a href="/contact.php">x</a>'
    assert _names(identify(Page.build({}, [], html))) == []
    assert _names(identify(Page.build({}, ["PHPSESSID"], html))) == ["PHP"]


def test_wordpress_and_its_server_are_listed():
    techs = identify(Page.build({"Server": "nginx/1.24.0"}, [], WORDPRESS_HTML))
    assert _names(techs) == ["WordPress", "nginx"]
    assert _by_name(techs, "WordPress")["version"] == "6.7.12"
    assert _by_name(techs, "nginx")["version"] == "1.24.0"


def test_other_platforms():
    cases = {
        "Drupal": ({"X-Generator": "Drupal 10 (https://www.drupal.org)"}, "<html></html>", "10"),
        "Shopify": ({}, '<script src="https://cdn.shopify.com/s/files/1/x.js"></script>', None),
        "PrestaShop": ({}, '<meta name="generator" content="PrestaShop"><script>var prestashop = {};</script>', None),
        "Wix": ({}, '<meta name="generator" content="Wix.com Website Builder">', None),
        "Magento": ({}, '<script type="text/x-magento-init">{}</script>'
                        '<link href="/static/version1700/frontend/Theme/x/css.css">', "2.x"),
        "TYPO3": ({}, '<meta name="generator" content="TYPO3 CMS"><link href="/typo3temp/a.css">', None),
    }
    for name, (headers, html, version) in cases.items():
        main = platform(identify(Page.build(headers, [], html)))
        assert main and main["name"] == name, name
        assert main["version"] == version, name


# ---------------------------------------------------------------------------
# End of life
# ---------------------------------------------------------------------------

def test_end_of_life_branches():
    eol = end_of_life({"name": "PHP", "version": "5.6.40"}, TODAY)
    assert eol["branch"] == "PHP 5" and eol["days"] > 3 * 365
    assert end_of_life({"name": "PHP", "version": "8.1.2"}, TODAY)["branch"] == "PHP 8.1"
    assert end_of_life({"name": "PHP", "version": "8.2.10"}, TODAY) is None   # supported until 31/12/2026
    assert end_of_life({"name": "PHP", "version": "8.3.1"}, TODAY) is None
    assert end_of_life({"name": "Magento", "version": "1.x"}, TODAY)["branch"] == "Magento 1"
    assert end_of_life({"name": "Magento", "version": "2.x"}, TODAY) is None
    assert end_of_life({"name": "Joomla", "version": "3.x"}, TODAY)["branch"] == "Joomla 3"
    assert end_of_life({"name": "Joomla", "version": "4.x+"}, TODAY)["branch"] == "Joomla 4"
    assert end_of_life({"name": "Drupal", "version": "7"}, TODAY)["branch"] == "Drupal 7"
    assert end_of_life({"name": "Drupal", "version": "10"}, TODAY) is None
    assert end_of_life({"name": "PHP", "version": None}, TODAY) is None


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class _Resp:
    def __init__(self, html, headers, status=200, cookies=()):
        self.text = html
        self.headers = headers
        self.status_code = status
        self.cookies = [SimpleNamespace(name=c) for c in cookies]


def _scan(resp):
    scanner = TechnologyScanner("https://www.example.it")
    scanner._get = lambda url, **kw: resp
    return scanner.scan()


def test_scanner_reports_the_stack_and_end_of_life_software():
    findings = _scan(_Resp(JOOMLA3_HTML, {"Server": "Apache", "X-Powered-By": "PHP/5.6.40"}))
    titles = {f.title: f for f in findings}
    stack = titles["Technologies Identified: Joomla 3.x, PHP 5.6.40, Apache"]
    assert stack.severity == Severity.INFO
    assert stack.raw_data["platform"] == "Joomla" and stack.raw_data["platform_version"] == "3.x"
    assert "Platform: Joomla 3.x." in stack.description

    joomla = titles["End-of-Life Software: Joomla 3.x"]
    assert joomla.severity in (Severity.HIGH, Severity.MEDIUM) and joomla.category == "configuration"
    assert joomla.raw_data["eol_branch"] == "Joomla 3" and joomla.raw_data["vulnerability_id"] == "eol-joomla"
    # PHP is reported by HeadersScanner ("Outdated/EOL PHP Version Detected"): not twice.
    assert [t for t in titles if t.startswith("End-of-Life")] == ["End-of-Life Software: Joomla 3.x"]


def test_scanner_ignores_error_and_challenge_pages():
    assert _scan(_Resp("<html>Just a moment...</html>", {"Server": "cloudflare", "CF-RAY": "x"}, status=403)) == []
    assert _scan(None) == []


def test_magento_shop_gets_a_high_end_of_life_finding():
    findings = _scan(_Resp(MAGENTO1_HTML, {"Server": "cloudflare", "CF-RAY": "x"}))
    eol = next(f for f in findings if f.title.startswith("End-of-Life"))
    assert eol.title == "End-of-Life Software: Magento 1.x"
    assert eol.severity == Severity.HIGH


# ---------------------------------------------------------------------------
# Scan record and pages
# ---------------------------------------------------------------------------

def _not_wordpress_scan():
    findings = _scan(_Resp(JOOMLA3_HTML, {"Server": "Apache", "X-Powered-By": "PHP/5.6.40"}))
    findings.append(Finding(category="dns", title="SPF Record Configured", severity=Severity.INFO, confidence=0.9))
    scan = ScanResult(target_url="https://www.example.it", status=ScanStatus.RUNNING, scan_mode="passive")
    finalize_scan_findings(findings, scan)
    scan.findings = findings
    return scan


def test_scan_stores_the_technologies_and_shows_the_platform():
    scan = _not_wordpress_scan()
    assert not scan.is_wordpress
    stored = json.loads(scan.technologies)
    assert [t["name"] for t in stored] == ["Joomla", "PHP", "Apache"]
    assert platform_label(scan) == "Joomla 3.x"
    assert wordpress_status(scan, "complete") == ("Joomla 3.x", "not WordPress")

    inv = software_inventory(scan)
    assert inv["platform"]["name"] == "Joomla"
    php = next(t for t in inv["technologies"] if t["name"] == "PHP")
    assert php["eol"]["branch"] == "PHP 5" and php["eol"]["severity"] == "high"
    assert scan_summary(scan)["wp_headline"] == "Joomla 3.x"


def test_wordpress_scans_keep_their_label():
    scan = SimpleNamespace(is_wordpress=True, wordpress_detected=True, technologies=json.dumps(
        [{"name": "WordPress", "category": "cms", "version": "6.7.12"}]))
    assert platform_label(scan) == ""
    assert platform_label(SimpleNamespace(is_wordpress=False, technologies=None)) == ""


def test_technologies_survive_the_database():
    from core import repository

    repository.init_db()
    scan = _not_wordpress_scan()
    scan.status = ScanStatus.COMPLETED
    scan.findings = []
    repository.save_scan(scan)
    again = repository.get_scan(scan.id)
    assert platform_label(again) == "Joomla 3.x"
    assert any(platform_label(s) == "Joomla 3.x" for s in repository.list_scans() if s.id == scan.id)


def test_every_profile_fingerprints_the_technology():
    from scanners.orchestrator import SCAN_PROFILES

    for mode, classes in SCAN_PROFILES.items():
        assert TechnologyScanner in classes, mode


def test_scan_page_shows_the_platform_instead_of_wordpress(client_for):
    from core import repository
    from tests.test_scan_coverage_false_green import _tenant_asset

    tenant, asset = _tenant_asset()
    scan = _not_wordpress_scan()
    scan.tenant_id, scan.asset_id = tenant, asset.id
    scan.status = ScanStatus.COMPLETED
    repository.save_scan(scan)
    repository.process_scan_findings(scan.id, tenant, asset.id, list(scan.findings))

    body = client_for(tenant).get(f"/scan/{scan.id}").get_data(as_text=True)
    assert "Joomla 3.x" in body
    assert "CMS platform" in body
    assert "end of life" in body          # PHP 5.6 row in the inventory
    assert "WordPress core" not in body

    history = client_for(tenant).get("/scans").get_data(as_text=True)
    assert "Joomla 3.x" in history
