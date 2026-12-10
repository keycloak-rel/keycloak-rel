"""Tests for rpmvercmp.py and oval_advisories.py. Run with: python3 -m unittest discover -s .github/scripts"""
import doctest
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import oval_advisories
import rpmvercmp


class VersionComparison(unittest.TestCase):
    def test_doctests(self):
        self.assertEqual(0, doctest.testmod(rpmvercmp).failed)

    def test_real_world_versions(self):
        older_first = [
            ("2.34-100.el9", "2.34-290.el9_9"),
            ("21.0.9.0.10-1.el9", "21.0.13.1.2-1.2.el9"),
            ("3.0.7-11.el9", "3.5.9-1.el9_9"),
            ("1.0^git1", "1.0.1"),
            ("1.0", "1.0^git1"),
            ("1.0a", "1.0.1"),
        ]
        for old, new in older_first:
            with self.subTest(old=old, new=new):
                self.assertEqual(-1, rpmvercmp.compare_version(old, new))
                self.assertEqual(1, rpmvercmp.compare_version(new, old))

    def test_leading_zeros_and_separators_are_ignored(self):
        self.assertEqual(0, rpmvercmp.compare_version("1.01", "1.1"))
        self.assertEqual(0, rpmvercmp.compare_version("1_0", "1.0"))


OVAL = """
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:l="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
 <definitions>
  <definition class="patch" id="d1">
   <metadata><title>RHSA-1: foo security update (Important)</title>
    <reference source="CVE" ref_id="CVE-2026-1"/>
   </metadata>
   <criteria operator="OR">
    <criterion test_ref="t-platform"/>
    <criteria operator="AND">
     <criterion test_ref="t-foo"/>
    </criteria>
   </criteria>
  </definition>
  <definition class="patch" id="d2">
   <metadata><title>RHSA-2: foo security update (Moderate)</title>
    <reference source="CVE" ref_id="CVE-2026-2"/>
   </metadata>
   <criteria operator="AND"><criterion test_ref="t-foo"/></criteria>
  </definition>
  <definition class="patch" id="d3">
   <metadata><title>RHSA-3: foo security update (Low)</title>
    <reference source="CVE" ref_id="CVE-2026-3"/>
   </metadata>
   <criteria operator="OR">
    <criterion test_ref="t-platform"/>
    <criteria operator="AND">
     <criterion test_ref="t-foo"/>
    </criteria>
   </criteria>
  </definition>
  <definition class="patch" id="d4">
   <metadata><title>RHSA-4: foo security update</title></metadata>
   <criteria operator="AND"><criterion test_ref="t-foo"/></criteria>
  </definition>
 </definitions>
 <tests>
  <l:rpminfo_test id="t-foo"><l:object object_ref="o-foo"/><l:state state_ref="s-foo"/></l:rpminfo_test>
 </tests>
 <objects><l:rpminfo_object id="o-foo"><l:name>foo</l:name></l:rpminfo_object></objects>
 <states>
  <l:rpminfo_state id="s-foo"><l:evr operation="less than">0:1.2-3.el9</l:evr></l:rpminfo_state>
 </states>
</oval_definitions>
"""


class Advisories(unittest.TestCase):
    def setUp(self):
        self.feed = oval_advisories.parse_feed(ET.fromstring(OVAL))

    def advisories(self, packages):
        return oval_advisories.applicable_advisories(self.feed, packages)

    def test_old_package_is_affected(self):
        self.assertEqual(
            {
                "RHSA-1: foo security update (Important)": {"CVE-2026-1"},
                "RHSA-2: foo security update (Moderate)": {"CVE-2026-2"},
                "RHSA-3: foo security update (Low)": {"CVE-2026-3"},
            },
            self.advisories({"foo": [("0", "1.2", "2.el9", "x86_64")]}),
        )

    def test_fixed_package_is_not_affected(self):
        self.assertEqual({}, self.advisories({"foo": [("0", "1.2", "3.el9", "x86_64")]}))

    def test_missing_package_is_not_affected(self):
        self.assertEqual({}, self.advisories({"bar": [("0", "1.0", "1.el9", "x86_64")]}))

    def test_upgrade_replaces_installed_version(self):
        installed = {"foo": [("0", "1.2", "2.el9", "x86_64")], "bar": [("0", "1", "1", "noarch")]}
        upgraded = oval_advisories.apply_upgrades(installed, ["foo-1.2-3.el9.x86_64 ubi-9-baseos-rpms 1 kB"])
        self.assertEqual([("0", "1.2", "3.el9", "x86_64")], upgraded["foo"])
        self.assertEqual(installed["bar"], upgraded["bar"])
        self.assertEqual({}, self.advisories(upgraded))

    def test_fixed_cves_are_compared_per_advisory(self):
        self.assertEqual(
            {"CVE-2026-1": {"RHSA-1"}},
            oval_advisories.fixed_advisory_cves(
                {"RHSA-1": {"CVE-2026-1", "CVE-2026-2"}},
                {"RHSA-1": {"CVE-2026-2"}},
            ),
        )

    @patch(
        "oval_advisories.urllib.request.urlopen",
        side_effect=[
            io.BytesIO(json.dumps([{"CVE": "CVE-2026-1", "severity": "moderate"}]).encode()),
            io.BytesIO(json.dumps([{"CVE": "CVE-2026-2", "severity": "important"}]).encode()),
            io.BytesIO(json.dumps([{"CVE": "CVE-2026-3", "severity": "critical"}]).encode()),
        ],
    )
    def test_red_hat_severity_is_looked_up_per_cve(self, urlopen):
        self.assertEqual(
            {
                "CVE-2026-1": "Moderate",
                "CVE-2026-2": "Important",
                "CVE-2026-3": "Critical",
            },
            oval_advisories.fetch_medium_plus_cve_severities(
                {"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4"}
            ),
        )
        self.assertEqual(3, urlopen.call_count)
        self.assertTrue(all(call.kwargs["timeout"] == 30 for call in urlopen.call_args_list))

    def test_microdnf_upgrade_rows_are_extracted_and_validated(self):
        output = """Upgrading:
  glibc-2.34-290.el9_9.x86_64  ubi-9-baseos-rpms  1.2 MB
  replacing glibc-2.34-100.el9.x86_64

Transaction Summary
"""
        self.assertEqual(
            ["glibc-2.34-290.el9_9.x86_64  ubi-9-baseos-rpms  1.2 MB"],
            oval_advisories.parse_upgrade_output(output),
        )

    def test_microdnf_nothing_to_do_is_an_empty_upgrade_list(self):
        self.assertEqual([], oval_advisories.parse_upgrade_output("Nothing to do.\n"))

    def test_microdnf_unexpected_upgrade_row_fails(self):
        with self.assertRaisesRegex(ValueError, "Unexpected line"):
            oval_advisories.parse_upgrade_output("Upgrading:\n  malformed row\n")

    def test_release_major_is_validated_from_os_release(self):
        with tempfile.TemporaryDirectory() as rootfs:
            os.makedirs(os.path.join(rootfs, "usr", "lib"))
            with open(os.path.join(rootfs, "usr", "lib", "os-release"), "w") as stream:
                stream.write('NAME="Red Hat Enterprise Linux"\nVERSION_ID="10.1"\n')
            self.assertEqual("10", oval_advisories.release_major(rootfs))

    @patch("oval_advisories.urllib.request.urlopen", side_effect=TimeoutError("timed out"))
    def test_oval_download_timeout_is_reported(self, urlopen):
        with tempfile.TemporaryDirectory() as rootfs:
            os.makedirs(os.path.join(rootfs, "usr", "lib"))
            with open(os.path.join(rootfs, "usr", "lib", "os-release"), "w") as stream:
                stream.write('VERSION_ID="9.6"\n')
            with self.assertRaisesRegex(RuntimeError, "Unable to download or parse"):
                oval_advisories.download_feed(rootfs)
            self.assertEqual(30, urlopen.call_args.kwargs["timeout"])


if __name__ == "__main__":
    unittest.main()
