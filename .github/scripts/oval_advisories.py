#!/usr/bin/env python3
"""
Lists the Red Hat security advisories (RHSA, from the OVAL feed) that are fixed by the package upgrades
available for a container image.

Usage: oval_advisories.py <rootfs> <installed-file> <upgrades-file>

  rootfs          extracted image, only usr/lib/os-release is read (to pick the OVAL feed for the RHEL major version)
  installed-file  output of: rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
  upgrades-file   the new package lines printed by microdnf, e.g. "glibc-2.34-290.el9_9.x86_64  ubi-9-baseos-rpms  1.2 MB"

Prints one title per advisory that applies to the installed packages but no longer applies once the upgrades are installed.

How the OVAL feed is structured (simplified):
  definition  one per advisory, with a tree of criteria (AND / OR) whose leaves are criterions
  criterion   points to a test
  test        "package X (object) must be older than version Y (state)"
"""
import bz2
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import namedtuple

from rpmvercmp import compare_evr

Feed = namedtuple("Feed", "objects states tests definitions")


def local_name(tag):
    """Strips the XML namespace: '{ns}name' -> 'name'."""
    return tag.rsplit("}", 1)[-1]


def read_installed(path):
    """Reads the 'rpm -qa' output into {name: [(epoch, version, release, arch), ...]}."""
    packages = {}
    for line in open(path).read().splitlines():
        if line.strip():
            name, epoch, version, release, arch = line.split("\t")
            packages.setdefault(name, []).append((epoch, version, release, arch))
    return packages


def apply_upgrades(installed, upgrade_lines):
    """
    Returns the package set after the upgrades: for each microdnf line the installed package
    of the same name and architecture is replaced by the new version.
    A line looks like: 'java-21-openjdk-headless-1:21.0.13.1.2-1.2.el9.x86_64  ubi-9-appstream-rpms  44 MB'
    """
    upgraded = {name: list(packages) for name, packages in installed.items()}
    for line in upgrade_lines:
        match = re.match(r"^\s*(\S+)-([^-\s]+)-([^-\s]+)\.(\w+)\s", line + " ")
        if not match:
            continue
        name, version, release, arch = match.groups()
        epoch = next((p[0] for p in installed.get(name, [])), "0")
        if ":" in version:  # microdnf prints a non-zero epoch as part of the version
            epoch, version = version.split(":", 1)
        others = [p for p in upgraded.get(name, []) if p[3] != arch]
        upgraded[name] = others + [(epoch, version, release, arch)]
    return upgraded


def download_feed(rootfs):
    """Downloads the OVAL feed for the RHEL major version of the image."""
    values = dict(line.strip().split("=", 1) for line in open(f"{rootfs}/usr/lib/os-release") if "=" in line)
    major = values["VERSION_ID"].strip('"').split(".")[0]
    url = f"https://security.access.redhat.com/data/oval/v2/RHEL{major}/rhel-{major}.oval.xml.bz2"
    return ET.fromstring(bz2.decompress(urllib.request.urlopen(url).read()))


def parse_feed(root):
    """Indexes the OVAL XML: package names, version states, tests and the advisory ('patch') definitions."""
    objects, states, tests, definitions = {}, {}, {}, []
    for section in root:
        for element in section:
            kind = local_name(element.tag)
            children = list(element)
            if kind == "rpminfo_object":
                objects[element.get("id")] = next((c.text for c in children if local_name(c.tag) == "name"), None)
            elif kind == "rpminfo_state":
                states[element.get("id")] = {local_name(c.tag): (c.get("operation"), c.text) for c in children}
            elif kind == "rpminfo_test":
                obj = next(c.get("object_ref") for c in children if local_name(c.tag) == "object")
                state = next((c.get("state_ref") for c in children if local_name(c.tag) == "state"), None)
                tests[element.get("id")] = (obj, state)
            elif kind == "definition" and element.get("class") == "patch":
                definitions.append(element)
    return Feed(objects, states, tests, definitions)


def test_matches(feed, test_id, packages):
    """
    Evaluates one test: True if a package of that name is installed and older than the version in the test.
    Returns None for tests that are not about RPM packages (e.g. "RHEL 9 is installed"), so they can be ignored.
    """
    if test_id not in feed.tests:
        return None
    obj, state = feed.tests[test_id]
    installed = packages.get(feed.objects.get(obj))
    if not installed:
        return False
    constraint = feed.states.get(state, {}) if state else {}
    if "evr" not in constraint:  # e.g. a signature check, doesn't depend on the version
        return True
    operation, fixed = constraint["evr"]
    epoch, rest = fixed.split(":", 1)
    version, release = rest.split("-", 1)
    return operation == "less than" and any(
        compare_evr((e, v, r), (epoch, version, release)) < 0 for e, v, r, _ in installed)


def criteria_match(feed, criteria, packages):
    """
    Evaluates an AND/OR tree of criteria. Tests that return None are left out;
    if nothing is left, the result is None (unknown) so it doesn't count as a match.
    """
    results = []
    for child in criteria:
        kind = local_name(child.tag)
        if kind == "criteria":
            results.append(criteria_match(feed, child, packages))
        elif kind == "criterion":
            results.append(test_matches(feed, child.get("test_ref"), packages))
    results = [r for r in results if r is not None]
    if not results:
        return None
    return any(results) if criteria.get("operator") == "OR" else all(results)


def applicable_advisories(feed, packages):
    """Returns the titles of all advisories that apply to the given packages."""
    titles = []
    for definition in feed.definitions:
        criteria = next((c for c in definition if local_name(c.tag) == "criteria"), None)
        if criteria is not None and criteria_match(feed, criteria, packages) is True:
            metadata = next(c for c in definition if local_name(c.tag) == "metadata")
            titles.append(next(c.text for c in metadata if local_name(c.tag) == "title"))
    return titles


def main(rootfs, installed_file, upgrades_file):
    installed = read_installed(installed_file)
    upgraded = apply_upgrades(installed, open(upgrades_file).read().splitlines())
    feed = parse_feed(download_feed(rootfs))
    fixed = set(applicable_advisories(feed, installed)) - set(applicable_advisories(feed, upgraded))
    for title in sorted(fixed):
        print(title)


if __name__ == "__main__":
    main(*sys.argv[1:4])
