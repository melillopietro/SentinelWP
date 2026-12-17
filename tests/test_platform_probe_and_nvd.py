"""Joomla and Magento: core CVEs from NVD (by CPE) and safe-active checks for
the exact version and critical exposures. No network: NVD answers and site
pages are faked.
"""
import json
from types import SimpleNamespace
from unittest.mock import patch

from core.models import Finding, ScanResult, ScanStatus, Severity
from core.vulnerability_intelligence import nvd_cpe_client
from core.vulnerability_intelligence.nvd_cpe_client import (
    fetch_product_cves, ranges_for_product, record_from_cve, sync_cms_cves,
)
from core.vulnerability_intelligence.version_matcher import is_version_affected
from scanners.orchestrator import SCAN_PROFILES
from scanners.platform_probe_scanner import (
    PlatformProbeScanner, joomla_version_from_manifest, magento1_version_from_release_notes, magento2_branch,
)

SECRET = "S3cr3t-DB-pass"


def _cve(cve_id, matches, score=9.8, status="Analyzed"):
    return {"cve": {
        "id": cve_id, "vulnStatus": status, "published": "2024-01-01T00:00:00", "lastModified": "2024-02-01T00:00:00",
        "descriptions": [{"lang": "en", "value": f"Issue in the product. Details of {cve_id}."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "vectorString": "CVSS:3.1/AV:N",
                                                    "baseSeverity": "CRITICAL"}}]},
        "references": [{"url": f"https://example.org/{cve_id}"}],
        "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }}


def _m(criteria, vulnerable=True, **bounds):
    return {"vulnerable": vulnerable, "criteria": criteria, **bounds}


def _affected(record, version):
    return any(is_version_affected(version, r).status == "affected" for r in record["software"][0]["affected_ranges"])


# ---------------------------------------------------------------------------
# NVD records
# ---------------------------------------------------------------------------

def test_joomla_range_from_cpe_configuration():
    item = _cve("CVE-2023-23752", [_m("cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*",
                                      versionStartIncluding="4.0.0", versionEndExcluding="4.2.8")])
    rec = record_from_cve(item, "joomla")
    sw = rec["software"][0]
    assert rec["cve"] == "CVE-2023-23752" and rec["source"] == "nvd"
    assert rec["wordfence_id"] == "nvd:joomla:CVE-2023-23752"
    assert sw["type"] == "core" and sw["slug"] == "joomla" and sw["patched_versions"] == ["4.2.8"]
    assert rec["cvss_score"] == 9.8 and rec["cvss_rating"] == "critical"
    assert _affected(rec, "4.2.7") and not _affected(rec, "4.2.8") and not _affected(rec, "3.10.12")


def test_exact_versions_and_patch_releases():
    item = _cve("CVE-2024-34102", [
        _m("cpe:2.3:a:adobe:magento:2.4.7:-:*:*:open_source:*:*:*"),
        _m("cpe:2.3:a:adobe:magento:2.4.6:p5:*:*:open_source:*:*:*"),
    ])
    rec = record_from_cve(item, "magento")
    assert _affected(rec, "2.4.7") and _affected(rec, "2.4.6-p5")
    assert not _affected(rec, "2.4.7-p1") and not _affected(rec, "1.9.4.5")


def test_magento_commerce_ranges_are_left_out():
    # Commerce 1.14.x next to Community 1.9.x: an Enterprise range must not match Community.
    item = _cve("CVE-2016-2212", [
        _m("cpe:2.3:a:magento:magento:*:*:*:*:enterprise:*:*:*", versionEndIncluding="1.14.2.2"),
        _m("cpe:2.3:a:adobe:commerce:2.4.7:-:*:*:*:*:*:*"),
    ])
    assert record_from_cve(item, "magento") is None


def test_magento_2_range_without_lower_bound_does_not_match_magento_1():
    item = _cve("CVE-2016-10704", [_m("cpe:2.3:a:magento:magento:*:*:*:*:open_source:*:*:*",
                                      versionEndExcluding="2.0.10")])
    rec = record_from_cve(item, "magento")
    assert rec["software"][0]["affected_ranges"][0]["from_version"] == "2.0"
    assert _affected(rec, "2.0.9") and not _affected(rec, "1.9.4.5")


def test_unmatchable_and_rejected_cves_are_skipped():
    every_version = _cve("CVE-2010-0001", [_m("cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*")])
    not_vulnerable = _cve("CVE-2010-0002", [_m("cpe:2.3:a:joomla:joomla\\!:3.0.0:*:*:*:*:*:*:*", vulnerable=False)])
    other_product = _cve("CVE-2010-0003", [_m("cpe:2.3:a:vendor:joomla_extension:1.0:*:*:*:*:*:*:*")])
    rejected = _cve("CVE-2010-0004", [_m("cpe:2.3:a:joomla:joomla\\!:3.0.0:*:*:*:*:*:*:*")], status="Rejected")
    for item in (every_version, not_vulnerable, other_product, rejected):
        assert record_from_cve(item, "joomla") is None


def test_ranges_are_not_duplicated():
    match = _m("cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*", versionStartIncluding="1.5.0", versionEndExcluding="3.10.15")
    cve = _cve("CVE-2024-21723", [match, dict(match)])["cve"]
    assert len(ranges_for_product(cve, ["cpe:2.3:a:joomla:joomla\\!:"])) == 1


class _NvdResp:
    def __init__(self, payload, status=200, headers=None):
        self._payload, self.status_code, self.headers = payload, status, headers or {}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def test_fetch_follows_pages_and_sends_the_key():
    calls = []

    def get(url, headers=None, timeout=None):
        calls.append((url, headers))
        start = int(url.rsplit("startIndex=", 1)[1])
        batch = [_cve(f"CVE-2024-{start + i}", []) for i in range(2)] if start < 4 else []
        return _NvdResp({"totalResults": 4, "vulnerabilities": batch})

    with patch.object(nvd_cpe_client, "PAGE_SIZE", 2), \
         patch("core.vulnerability_intelligence.api_status.nvd_window.acquire"):
        items = fetch_product_cves("joomla", "joomla\\!", api_key="k" * 36, get=get)
    assert len(items) == 4 and len(calls) == 2
    assert "virtualMatchString=cpe:2.3:a:joomla:joomla%5C%21" in calls[0][0]
    assert calls[0][1] == {"apiKey": "k" * 36}


def test_sync_stores_one_record_per_cve_and_platform():
    joomla = [_cve("CVE-2023-23752", [_m("cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*",
                                         versionStartIncluding="4.0.0", versionEndExcluding="4.2.8")])]
    magento = [_cve("CVE-2020-9664", [_m("cpe:2.3:a:magento:magento:*:*:*:*:open_source:*:*:*",
                                         versionStartIncluding="1.0", versionEndIncluding="1.9.4.5")])]

    def get(url, headers=None, timeout=None):
        if "keywordSearch" in url or "*:*:*:*:*:*:*" in url.replace("%2A", "*").split("virtualMatchString=")[-1][:30]:
            items = []  # extension queries: see test_extension_records
        elif "joomla" in url:
            items = joomla
        elif "magento" in url:
            items = magento  # the same CVE under every Adobe product: stored once
        else:
            items = []
        return _NvdResp({"totalResults": len(items), "vulnerabilities": items})

    stored = []
    with patch("core.vulnerability_intelligence.api_status.nvd_window.acquire"):
        stats = sync_cms_cves(get=get, upsert=stored.append)
    assert stats["joomla"] == {"stored": 1, "skipped_without_range": 0}
    assert stats["magento"] == {"stored": 1, "skipped_without_range": 0}
    assert stats["drupal"] == stats["ghost"] == stats["prestashop"] == {"stored": 0, "skipped_without_range": 0}
    assert {k for k in stats if k.endswith("_extensions")} == {
        "joomla_extensions", "magento_extensions", "drupal_extensions", "prestashop_extensions"}
    assert [r["wordfence_id"] for r in stored] == ["nvd:joomla:CVE-2023-23752", "nvd:magento:CVE-2020-9664"]


def test_sync_all_survives_an_nvd_failure():
    from core.vulnerability_intelligence import service

    with patch.object(service, "_sync_wordfence_inner", return_value={"status": "success"}), \
         patch.object(service, "_sync_kev_inner", return_value={"status": "success"}), \
         patch.object(service, "_sync_cms_cves_inner", side_effect=RuntimeError("NVD down")), \
         patch.object(service, "_sync_plugin_metadata_inner", return_value={}), \
         patch.object(service, "_enrich_with_nvd_inner", return_value={}), \
         patch("core.vulnerability_intelligence.curated_advisories.seed_curated_advisories"):
        result = service.sync_all()
    assert result["nvd_cms"]["status"] == "error"
    assert result["wordfence"]["status"] == "success"


# ---------------------------------------------------------------------------
# Matching during a scan
# ---------------------------------------------------------------------------

JOOMLA_RECORD = {
    "id": "r1", "cve": "CVE-2023-40626", "cvss_score": 6.5, "source": "nvd", "title": "Joomla issue",
    "patched_versions_json": '["3.10.14"]',
    "affected_ranges": [{"from_version": "1.6.0", "from_inclusive": 1, "to_version": "3.10.14", "to_inclusive": 0}],
}


def _vulns_for(slug, kind):
    return [dict(JOOMLA_RECORD)] if (slug, kind) == ("joomla", "core") else []


def test_platform_core_cves_are_matched_on_the_exact_version():
    from core.vulnerability_intelligence import service

    with patch.object(service.vuln_repo, "get_vulnerabilities_for_slug", side_effect=_vulns_for), \
         patch.object(service.vuln_repo, "get_kev_status", return_value=None):
        hit = service.match_scan_findings(None, [], platforms=[{"slug": "joomla", "version": "3.10.12"}])
        fixed = service.match_scan_findings(None, [], platforms=[{"slug": "joomla", "version": "3.10.14"}])
        branch_only = service.match_scan_findings(None, [], platforms=[{"slug": "joomla", "version": None}])
    assert [m["cve"] for m in hit] == ["CVE-2023-40626"]
    assert hit[0]["software_type"] == "core" and hit[0]["slug"] == "joomla"
    assert fixed == [] and branch_only == []


def _probe_finding(version="3.10.12", exact=True):
    return Finding(category="information_disclosure", title=f"Joomla Version Identified: {version}",
                   severity=Severity.INFO, confidence=0.9,
                   raw_data={"platform": "Joomla", "platform_version": version,
                             "version_source": "/administrator/manifests/files/joomla.xml", "exact_version": exact})


def _stack_finding():
    return Finding(category="information_disclosure", title="Technologies Identified: Joomla 3.x",
                   severity=Severity.INFO, confidence=0.9,
                   raw_data={"technologies": [{"name": "Joomla", "category": "cms", "category_label": "CMS",
                                               "version": "3.x", "confidence": 0.95, "evidence": ["page HTML"]}],
                             "platform": "Joomla"})


def test_pipeline_reports_joomla_cves_and_the_exact_version():
    from core import scan_pipeline
    from core.vulnerability_intelligence import service

    scan = ScanResult(target_url="https://j.example.it", status=ScanStatus.RUNNING, scan_mode="safe-active")
    with patch.object(service.vuln_repo, "get_vulnerabilities_for_slug", side_effect=_vulns_for), \
         patch.object(service.vuln_repo, "get_kev_status", return_value=None):
        out = scan_pipeline.finalize_scan_findings([_stack_finding(), _probe_finding()], scan)
    vuln = next(f for f in out if f.category == "vulnerability_intelligence")
    assert vuln.title == "Vulnerability: CVE-2023-40626 — joomla 3.10.12"
    assert vuln.raw_data["vulnerability_id"] == "core:joomla:CVE-2023-40626"
    assert vuln.severity == Severity.MEDIUM and vuln.confidence == 0.95
    techs = json.loads(scan.technologies)
    assert techs[0]["version"] == "3.10.12"
    assert techs[0]["evidence"][0] == "version from /administrator/manifests/files/joomla.xml"
    assert scan.is_wordpress is False


def test_branch_only_version_does_not_drive_a_cve_match():
    from core import scan_pipeline
    from core.vulnerability_intelligence import service

    scan = ScanResult(target_url="https://m.example.it", status=ScanStatus.RUNNING, scan_mode="safe-active")
    with patch.object(service.vuln_repo, "get_vulnerabilities_for_slug", side_effect=_vulns_for) as lookup:
        scan_pipeline.finalize_scan_findings([_stack_finding(), _probe_finding("3.10", exact=False)], scan)
    assert ("joomla", "core") not in [c.args for c in lookup.call_args_list]


def test_a_cve_proven_by_an_exposure_is_not_reported_twice():
    from core import scan_pipeline
    from core.vulnerability_intelligence import service

    record = dict(JOOMLA_RECORD, cve="CVE-2023-23752",
                  affected_ranges=[{"from_version": "4.0.0", "from_inclusive": 1, "to_version": "4.2.8",
                                    "to_inclusive": 0}])
    exposure = Finding(category="exposure", title="Joomla API Exposes Site Configuration (CVE-2023-23752)",
                       severity=Severity.CRITICAL, confidence=0.95,
                       raw_data={"cve": "CVE-2023-23752", "reports_cve": True})
    scan = ScanResult(target_url="https://j.example.it", status=ScanStatus.RUNNING, scan_mode="safe-active")
    with patch.object(service.vuln_repo, "get_vulnerabilities_for_slug",
                      side_effect=lambda s, k: [dict(record)] if (s, k) == ("joomla", "core") else []), \
         patch.object(service.vuln_repo, "get_kev_status", return_value=None):
        out = scan_pipeline.finalize_scan_findings([_stack_finding(), _probe_finding("4.2.7"), exposure], scan)
    assert [f.title for f in out if "CVE-2023-23752" in f.title] == [exposure.title]


# ---------------------------------------------------------------------------
# Safe-active scanner
# ---------------------------------------------------------------------------

JOOMLA_HOME = ('<html><head><meta name="generator" content="Joomla! - Open Source Content Management" />'
               '<script src="/media/vendor/jquery/js/jquery.min.js"></script>'
               '<script class="joomla-script-options new">{}</script></head></html>')
MAGENTO1_HOME = ('<html><head><link href="/skin/frontend/shop/default/css/styles.css">'
                 "<script>Mage.Cookies.path = '/';</script></head></html>")

JOOMLA_MANIFEST = ('<?xml version="1.0"?><extension type="file" method="upgrade"><name>files_joomla</name>'
                   '<author>Joomla! Project</author><version>4.2.7</version></extension>')
JOOMLA_API_LEAK = json.dumps({"data": [
    {"type": "application", "attributes": {"user": "jdbuser", "id": 224}},
    {"type": "application", "attributes": {"password": SECRET, "id": 224}},
    {"type": "application", "attributes": {"db": "joomla_db", "id": 224}},
]})
MAGENTO_LOCAL_XML = (f"<config><global><crypt><key>abc123</key></crypt><resources><default_setup><connection>"
                     f"<host>localhost</host><username>mage</username><password>{SECRET}</password>"
                     f"<dbname>shop</dbname></connection></default_setup></resources></global></config>")


def _page(text, status=200):
    return SimpleNamespace(status_code=status, text=text, headers={}, cookies=[])


def _run(pages):
    scanner = PlatformProbeScanner("https://www.example.it")
    requested = []

    def get(url, **kw):
        path = url.replace("https://www.example.it", "") or "/"
        requested.append(path)
        return pages.get(path, _page("Not Found", 404))
    scanner._get = get
    return scanner.scan(), requested


def test_joomla_version_and_api_configuration_leak():
    findings, _ = _run({
        "/": _page(JOOMLA_HOME),
        "/administrator/manifests/files/joomla.xml": _page(JOOMLA_MANIFEST),
        "/api/index.php/v1/config/application?public=true": _page(JOOMLA_API_LEAK),
        "/administrator/": _page('<form><input name="username"></form> Joomla! Administrator'),
    })
    by_title = {f.title: f for f in findings}
    version = by_title["Joomla Version Identified: 4.2.7"]
    assert version.raw_data["exact_version"] is True
    leak = by_title["Joomla API Exposes Site Configuration (CVE-2023-23752)"]
    assert leak.severity == Severity.CRITICAL and leak.cve_id == "CVE-2023-23752"
    assert leak.raw_data["exposed_keys"] == ["db", "password", "user"]
    assert leak.raw_data["reports_cve"] is True
    assert by_title["Joomla Admin Login Publicly Accessible"].severity == Severity.LOW
    # The secret itself is never kept.
    assert SECRET not in json.dumps([(f.title, f.description, f.raw_data) for f in findings])


def test_patched_joomla_is_not_probed_for_the_api_leak():
    manifest = JOOMLA_MANIFEST.replace("4.2.7", "5.2.6")
    findings, requested = _run({"/": _page(JOOMLA_HOME),
                                "/administrator/manifests/files/joomla.xml": _page(manifest)})
    assert "/api/index.php/v1/config/application?public=true" not in requested
    assert [f.title for f in findings] == ["Joomla Version Identified: 5.2.6"]


def test_soft_404_pages_are_not_exposures():
    # A site that answers 200 with its homepage for every path.
    page = _page(JOOMLA_HOME)
    findings, _ = _run({p: page for p in (
        "/", "/administrator/manifests/files/joomla.xml", "/language/en-GB/en-GB.xml",
        "/language/en-GB/langmetadata.xml", "/api/index.php/v1/config/application?public=true",
        "/configuration.php.bak", "/configuration.php~", "/administrator/")})
    assert findings == []


def test_joomla_configuration_backup():
    backup = f"<?php class JConfig {{ public $user = 'j'; public $password = '{SECRET}'; public $secret = 'x'; }}"
    findings, _ = _run({"/": _page(JOOMLA_HOME), "/configuration.php~": _page(backup)})
    leak = next(f for f in findings if f.title == "Joomla Configuration Backup Exposed")
    assert leak.severity == Severity.CRITICAL
    assert leak.raw_data["exposed_keys"] == ["password", "secret", "user"]
    assert SECRET not in leak.description + json.dumps(leak.raw_data)


def test_magento_1_version_local_xml_and_downloader():
    findings, requested = _run({
        "/": _page(MAGENTO1_HOME),
        "/RELEASE_NOTES.txt": _page("==== 1.9.4.5 ====\n\n=== Improvements ===\nMagento security patch"),
        "/app/etc/local.xml": _page(MAGENTO_LOCAL_XML),
        "/downloader/": _page("<title>Magento Connect Manager</title>"),
        "/admin/": _page('<input name="login[username]">'),
    })
    by_title = {f.title: f for f in findings}
    assert by_title["Magento Version Identified: 1.9.4.5"].raw_data["exact_version"] is True
    leak = by_title["Magento Configuration File Exposed"]
    assert leak.severity == Severity.CRITICAL
    assert leak.raw_data["exposed_keys"] == ["crypt", "dbname", "host", "key", "password", "username"]
    assert SECRET not in json.dumps([(f.description, f.raw_data) for f in findings])
    assert by_title["Magento Connect Manager Exposed (/downloader/)"].severity == Severity.HIGH
    assert "Magento Admin Login Publicly Accessible" in by_title
    assert "/magento_version" not in requested  # a Magento 1 shop


def test_magento_1_enterprise_version_is_not_matched_against_community_cves():
    findings, _ = _run({"/": _page(MAGENTO1_HOME),
                        "/RELEASE_NOTES.txt": _page("==== 1.14.4.5 ====\nMagento Enterprise")})
    version = next(f for f in findings if f.title.startswith("Magento Version"))
    assert version.title == "Magento Version Identified: 1.14.4.5" and version.raw_data["exact_version"] is False


def test_magento_2_branch_is_not_an_exact_version():
    m2_home = '<script type="text/x-magento-init">{}</script><link href="/static/version17/frontend/A/b/c.css">'
    findings, requested = _run({"/": _page(m2_home), "/magento_version": _page("Magento/2.4 (Community)")})
    version = next(f for f in findings if f.title.startswith("Magento Version"))
    assert version.title == "Magento Version Identified: 2.4" and version.raw_data["exact_version"] is False
    assert "/RELEASE_NOTES.txt" not in requested


def test_other_sites_get_no_probe():
    findings, requested = _run({"/": _page('<link href="/wp-content/themes/x/style.css">')})
    assert findings == [] and requested == ["/"]


def test_parsers():
    assert joomla_version_from_manifest(JOOMLA_MANIFEST) == "4.2.7"
    assert joomla_version_from_manifest("<html><version>1.0</version></html>") is None
    assert magento1_version_from_release_notes("==== 1.9.3.10 ====\nMagento") == "1.9.3.10"
    assert magento2_branch("Magento/2.4 (Community)") == "2.4"
    assert magento2_branch("<html>") is None


def test_probes_run_only_in_active_profiles():
    assert PlatformProbeScanner not in SCAN_PROFILES["passive"]
    assert PlatformProbeScanner in SCAN_PROFILES["safe-active"]
    assert PlatformProbeScanner in SCAN_PROFILES["full"]
