"""Tests for rpmvercmp.py and oval_advisories.py. Run with: python3 -m unittest discover -s .github/scripts"""
import doctest
import unittest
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
   <metadata><title>RHSA-1: foo security update (Important)</title></metadata>
   <criteria operator="OR">
    <criterion test_ref="t-platform"/>
    <criteria operator="AND">
     <criterion test_ref="t-foo"/>
    </criteria>
   </criteria>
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
        self.assertEqual(["RHSA-1: foo security update (Important)"], self.advisories({"foo": [("0", "1.2", "2.el9", "x86_64")]}))

    def test_fixed_package_is_not_affected(self):
        self.assertEqual([], self.advisories({"foo": [("0", "1.2", "3.el9", "x86_64")]}))

    def test_missing_package_is_not_affected(self):
        self.assertEqual([], self.advisories({"bar": [("0", "1.0", "1.el9", "x86_64")]}))

    def test_upgrade_replaces_installed_version(self):
        installed = {"foo": [("0", "1.2", "2.el9", "x86_64")], "bar": [("0", "1", "1", "noarch")]}
        upgraded = oval_advisories.apply_upgrades(installed, ["foo-1.2-3.el9.x86_64 ubi-9-baseos-rpms 1 kB"])
        self.assertEqual([("0", "1.2", "3.el9", "x86_64")], upgraded["foo"])
        self.assertEqual(installed["bar"], upgraded["bar"])
        self.assertEqual([], self.advisories(upgraded))


if __name__ == "__main__":
    unittest.main()
