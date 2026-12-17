"""
Step 3 (vulnerability intelligence accuracy) regression tests:
- version comparison: '6.4' == '6.4.0', non-numeric versions are unknown
- records without ranges are not reported as confirmed
- advisories without a CVE do not collapse into one finding
- a CVE mentioned by a non-vulnerability finding does not suppress the CVE finding
- low-confidence plugin versions are not presented as confirmed
- vulnerability findings keep the same fingerprint across scans
- vulnerability_software rows are not duplicated by resyncs
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import scan_pipeline
from core.models import Finding, Severity
from core.vulnerability_intelligence import repository as vuln_repo
from core.vulnerability_intelligence import service
from core.vulnerability_intelligence.version_matcher import (
    compare_versions, is_version_affected, parse_version,
)

R = lambda lo, hi, lo_inc=True, hi_inc=True: {  # noqa: E731
    "from_version": lo, "from_inclusive": lo_inc, "to_version": hi, "to_inclusive": hi_inc,
}


class TestVersionComparison(unittest.TestCase):
    def test_missing_component_equals_zero(self):
        self.assertEqual(compare_versions(parse_version("6.4"), parse_version("6.4.0")), 0)
        self.assertEqual(is_version_affected("6.4", R("6.4.0", "6.4.3")).status, "affected")
        self.assertEqual(is_version_affected("6.4", R("", "6.4.0", hi_inc=False)).status, "not_affected")
        self.assertEqual(is_version_affected("6.4.0", R("6.4", "6.4.3")).status, "affected")

    def test_existing_orderings_still_hold(self):
        cases = [("6.10", "6.9", 1), ("5.0", "5.0-beta1", 1), ("5.0-rc1", "5.0-beta2", 1),
                 ("1.2.3.4", "1.2.3", 1), ("6.4", "6.4.1", -1)]
        for a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(compare_versions(parse_version(a), parse_version(b)), expected)

    def test_non_numeric_versions_are_unknown(self):
        for v in ("trunk", "unknown", "dev-master", ""):
            with self.subTest(v=v):
                self.assertEqual(is_version_affected(v, R("", "9.9")).status, "version_unknown")

    def test_leading_v_is_accepted(self):
        self.assertEqual(parse_version("v1.2.3"), (1, 2, 3))

    def test_empty_ranges_are_range_unknown(self):
        self.assertEqual(service._match_vuln_ranges("2.0", []).status, "range_unknown")


def _vuln(vid, cve=None, ranges=None, cvss=9.1):
    return {
        "id": vid, "cve": cve, "cvss_score": cvss, "source": "wordfence",
        "affected_ranges": [R("", "2.5")] if ranges is None else ranges,
        "patched_versions_json": '["2.6"]', "references_json": [],
    }


class _RepoPatch(unittest.TestCase):
    """Patch the intel repository with in-memory records: {('foo','plugin'): [...]}."""
    records = {}

    def setUp(self):
        self.patches = [
            patch.object(service.vuln_repo, "get_vulnerabilities_for_slug",
                         side_effect=lambda slug, t: list(self.records.get((slug, t), []))),
            patch.object(service.vuln_repo, "get_kev_status", return_value=None),
            patch.object(service.vuln_repo, "get_plugin_metadata", return_value=None),
            patch.object(scan_pipeline, "OSV_LIVE_ENRICHMENT_ENABLED", False),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    @staticmethod
    def _plugin_finding(slug, version, confidence="high"):
        return Finding(scan_id="s1", category="plugins", title=f"Plugin {slug}", description="",
                       severity=Severity.INFO, confidence=0.9,
                       raw_data={"slug": slug, "version": version, "version_confidence": confidence})

    @staticmethod
    def _vuln_findings(findings):
        return [f for f in findings if f.category == "vulnerability_intelligence"]


class TestMatching(_RepoPatch):
    def test_advisories_without_cve_are_kept_separate(self):
        self.records = {("foo", "plugin"): [_vuln("wf-1"), _vuln("wf-2"), _vuln("wf-3")]}
        matches = service.match_scan_findings(None, [{"slug": "foo", "version": "2.0"}])
        self.assertEqual(len(matches), 3)

    def test_record_without_ranges_is_not_confirmed(self):
        self.records = {("foo", "plugin"): [_vuln("wf-9", cve="CVE-2099-1", ranges=[])]}
        out = scan_pipeline.apply_vulnerability_intelligence([self._plugin_finding("foo", "2.0")], "s1", None)
        vulns = self._vuln_findings(out)
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0].raw_data["match_status"], "version_unknown")
        self.assertLessEqual(vulns[0].confidence, 0.4)
        self.assertNotEqual(vulns[0].severity, Severity.CRITICAL)

    def test_cve_in_non_vulnerability_finding_does_not_suppress_it(self):
        self.records = {("wordpress", "core"): [_vuln("core-1", cve="CVE-2026-87902", ranges=[R("7.0", "7.1.1")], cvss=9.8)]}
        precondition = Finding(
            scan_id="s1", category="configuration", title="Theme precondition for CVE-2026-87902",
            description="", severity=Severity.HIGH, confidence=0.8,
            raw_data={"cve": "CVE-2026-87902", "themes": ["twentytwelve"]},
        )
        out = scan_pipeline.apply_vulnerability_intelligence([precondition], "s1", "7.0")
        vulns = self._vuln_findings(out)
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0].severity, Severity.CRITICAL)
        self.assertEqual(vulns[0].cve_id, "CVE-2026-87902")

    def test_cve_already_reported_by_osv_is_not_duplicated(self):
        self.records = {("foo", "plugin"): [_vuln("wf-1", cve="CVE-2099-7")]}
        osv = Finding(scan_id="s1", category="vulnerability_intelligence", title="OSV", description="",
                      severity=Severity.HIGH, confidence=0.9, raw_data={"cve": "CVE-2099-7"})
        out = scan_pipeline.apply_vulnerability_intelligence(
            [osv, self._plugin_finding("foo", "2.0")], "s1", None)
        self.assertEqual(len(self._vuln_findings(out)), 1)

    def test_advisory_without_cve_is_named_by_its_title(self):
        rec = _vuln("wf-5", cve=None)
        rec["title"] = "Foo <= 2.5 - Reflected Cross-Site Scripting"
        self.records = {("foo", "plugin"): [rec]}
        out = scan_pipeline.apply_vulnerability_intelligence([self._plugin_finding("foo", "2.0")], "s1", None)
        title = self._vuln_findings(out)[0].title
        self.assertIn("Reflected Cross-Site Scripting", title)
        self.assertNotIn("Unknown CVE", title)

    def test_low_confidence_version_is_not_presented_as_confirmed(self):
        self.records = {("foo", "plugin"): [_vuln("wf-1", cve="CVE-2099-2")]}
        low = scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", "2.0", confidence="low")], "s1", None)
        high = scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", "2.0", confidence="high")], "s1", None)
        self.assertLessEqual(self._vuln_findings(low)[0].confidence, 0.5)
        self.assertIn("low confidence", self._vuln_findings(low)[0].description)
        self.assertEqual(self._vuln_findings(high)[0].confidence, 0.95)

    def test_core_version_is_always_trusted(self):
        self.records = {("wordpress", "core"): [_vuln("core-2", cve="CVE-2099-3", ranges=[R("6.0", "6.4.2")])]}
        out = scan_pipeline.apply_vulnerability_intelligence([], "s1", "6.4")
        self.assertEqual(self._vuln_findings(out)[0].confidence, 0.95)


class TestStableFingerprints(_RepoPatch):
    def _fingerprint(self, finding):
        from core.repository import compute_finding_fingerprint
        raw = finding.raw_data
        scanner_id = raw.get("scanner") or finding.category
        finding_type = raw.get("finding_type") or finding.category
        location = raw.get("location") or raw.get("path") or finding.reference or ""
        identifier = finding.cve_id or raw.get("cve_id") or raw.get("vulnerability_id") or finding.title
        return compute_finding_fingerprint("t", "a", scanner_id, finding_type, location, identifier)

    def test_plugin_cve_finding_survives_a_version_change(self):
        self.records = {("foo", "plugin"): [_vuln("wf-1", cve="CVE-2099-4")]}
        first = self._vuln_findings(scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", "2.0")], "s1", None))[0]
        second = self._vuln_findings(scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", "2.4")], "s2", None))[0]
        self.assertNotEqual(first.title, second.title)
        self.assertEqual(self._fingerprint(first), self._fingerprint(second))

    def test_same_cve_on_two_components_stays_distinct(self):
        self.records = {("foo", "plugin"): [_vuln("wf-1", cve="CVE-2099-5")],
                        ("bar", "plugin"): [_vuln("wf-2", cve="CVE-2099-5")]}
        out = self._vuln_findings(scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", "2.0"), self._plugin_finding("bar", "2.0")], "s1", None))
        self.assertEqual(len(out), 2)
        self.assertNotEqual(self._fingerprint(out[0]), self._fingerprint(out[1]))

    def test_unverified_advisory_survives_a_count_change(self):
        self.records = {("foo", "plugin"): [_vuln("wf-1", cve="CVE-2099-6")]}
        first = self._vuln_findings(scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", None)], "s1", None))[0]
        self.records = {("foo", "plugin"): [_vuln("wf-1", cve="CVE-2099-6"), _vuln("wf-7", cve="CVE-2099-8")]}
        second = self._vuln_findings(scan_pipeline.apply_vulnerability_intelligence(
            [self._plugin_finding("foo", None)], "s2", None))[0]
        self.assertNotEqual(first.title, second.title)
        self.assertEqual(self._fingerprint(first), self._fingerprint(second))

    def test_core_update_finding_survives_a_version_change(self):
        with patch.object(scan_pipeline, "recommended_security_release", return_value="6.4.10"):
            a = scan_pipeline.add_core_maintenance_findings([], "s1", "6.4.1")[0]
            b = scan_pipeline.add_core_maintenance_findings([], "s2", "6.4.5")[0]
        self.assertNotEqual(a.title, b.title)
        self.assertEqual(self._fingerprint(a), self._fingerprint(b))


class TestSoftwareRowsNotDuplicated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "intel.db")
        self.patch = patch.object(vuln_repo, "DATABASE_PATH", self.db)
        self.patch.start()
        vuln_repo._vuln_conn = None
        vuln_repo.init_vuln_intel_db()

    def tearDown(self):
        if vuln_repo._vuln_conn is not None:
            vuln_repo._vuln_conn.close()
            vuln_repo._vuln_conn = None
        self.patch.stop()
        self.tmp.cleanup()

    @staticmethod
    def _record(slugs, to_version="2.5"):
        return {
            "id": "rec-1", "wordfence_id": "wf-rec-1", "cve": "CVE-2099-9", "title": "t",
            "description": "", "source": "wordfence", "references": [],
            "software": [
                {"type": "plugin", "name": s, "slug": s, "patched": True, "patched_versions": ["9"],
                 "affected_ranges": [R("", to_version)]}
                for s in slugs
            ],
        }

    def _rows(self):
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute("SELECT slug FROM vulnerability_software ORDER BY slug").fetchall(), \
                conn.execute("SELECT COUNT(*) FROM vulnerability_affected_ranges").fetchone()[0]
        finally:
            conn.close()

    def test_resync_updates_instead_of_duplicating(self):
        vuln_repo.upsert_vulnerability_record(self._record(["foo"]))
        vuln_repo.upsert_vulnerability_record(self._record(["foo"], to_version="2.7"))
        rows, ranges = self._rows()
        self.assertEqual(rows, [("foo",)])
        self.assertEqual(ranges, 1)
        stored = vuln_repo.get_vulnerabilities_for_slug("foo", "plugin")
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["affected_ranges"][0]["to_version"], "2.7")

    def test_components_dropped_by_the_source_stop_matching(self):
        vuln_repo.upsert_vulnerability_record(self._record(["foo", "bar"]))
        vuln_repo.upsert_vulnerability_record(self._record(["foo"]))
        self.assertEqual(vuln_repo.get_vulnerabilities_for_slug("bar", "plugin"), [])

    def test_existing_duplicates_are_cleaned_at_init(self):
        vuln_repo.upsert_vulnerability_record(self._record(["foo"]))
        conn = vuln_repo._get_vuln_conn()
        with conn:
            conn.execute(
                "INSERT INTO vulnerability_software (id, vulnerability_id, type, name, slug) "
                "VALUES ('legacy-random-id', 'rec-1', 'plugin', 'foo', 'foo')"
            )
        self.assertEqual(len(self._rows()[0]), 2)
        vuln_repo.init_vuln_intel_db()
        self.assertEqual(len(self._rows()[0]), 1)


if __name__ == "__main__":
    unittest.main()


class TestScanModeSpelling(unittest.TestCase):
    def test_underscore_spelling_is_not_downgraded_to_passive(self):
        from scanners.orchestrator import VALID_MODES, normalize_scan_mode
        self.assertEqual(normalize_scan_mode("safe_active"), "safe-active")
        self.assertEqual(normalize_scan_mode(" Safe-Active "), "safe-active")
        self.assertEqual(normalize_scan_mode(None), "passive")
        self.assertIn(normalize_scan_mode("safe_active"), VALID_MODES)


class TestFeedOverCurated(_RepoPatch):
    def test_curated_record_yields_to_feed_record_with_same_cve(self):
        curated = _vuln("cur-1", cve="CVE-2099-9", ranges=[R("4.7", "7.1.1")])
        curated["source"] = "sentinel_curated"
        feed = _vuln("wf-1", cve="CVE-2099-9", ranges=[R("6.7", "6.7.8"), R("7.1", "7.1.1")])
        self.records = {("wordpress", "core"): [curated, feed]}
        # 6.7.12 is past the 6.7 branch fix: the coarse curated range must not flag it.
        self.assertEqual(service.match_scan_findings("6.7.12", []), [])
        self.assertEqual(len(service.match_scan_findings("6.7.5", [])), 1)

    def test_curated_record_still_used_when_no_feed_has_it(self):
        curated = _vuln("cur-1", cve="CVE-2099-9", ranges=[R("4.7", "7.1.1")])
        curated["source"] = "sentinel_curated"
        self.records = {("wordpress", "core"): [curated]}
        self.assertEqual(len(service.match_scan_findings("6.7.12", [])), 1)

    def test_informational_advisory_is_info_not_a_vulnerability(self):
        rec = _vuln("wf-7", cve="CVE-2017-14990", ranges=[R("", "9.9")], cvss=5.3)
        rec["informational"] = 1
        self.records = {("wordpress", "core"): [rec]}
        out = scan_pipeline.apply_vulnerability_intelligence([], "s1", "7.2")
        vulns = self._vuln_findings(out)
        self.assertEqual(vulns[0].severity, Severity.INFO)
        self.assertTrue(vulns[0].title.startswith("Advisory (informational)"))


class TestCuratedBackports(unittest.TestCase):
    def test_cve_2026_87902_ranges_follow_branch_security_releases(self):
        from core.vulnerability_intelligence.curated_advisories import CVE_2026_87902_RANGES
        from core.vulnerability_intelligence.version_matcher import is_version_affected

        def affected(v):
            return any(is_version_affected(v, r).status == "affected" for r in CVE_2026_87902_RANGES)
        self.assertTrue(affected("5.2.20"))
        self.assertTrue(affected("6.7.8"))
        self.assertFalse(affected("6.7.12"))
        self.assertTrue(affected("7.1.1"))
        self.assertFalse(affected("7.1.2"))


class TestGeneratorVersions(unittest.TestCase):
    def test_generator_tag_version_is_high_confidence(self):
        from scanners.plugin_scanner import PluginScanner
        html = ('<meta name="generator" content="WPML ver:4.6.9 stt:3,27;" />'
                '<meta name="generator" content="Employee Directory v4.5.6 - https://emdplugins.com" />'
                '<link href="/wp-content/plugins/sitepress-multilingual-cms/x.css?ver=1">')
        scanner = PluginScanner("https://example.com")
        scanner.ENABLE_ACTIVE_PROBE = False
        resp = MagicMock(status_code=200, text=html)
        with patch.object(scanner, "_get", return_value=resp):
            scanner.scan()
        by_slug = {f.raw_data["slug"]: f.raw_data for f in scanner.findings if f.raw_data.get("slug")}
        self.assertEqual(by_slug["sitepress-multilingual-cms"]["version"], "4.6.9")
        self.assertEqual(by_slug["sitepress-multilingual-cms"]["version_confidence"], "high")
        self.assertEqual(by_slug["employee-directory"]["version"], "4.5.6")
