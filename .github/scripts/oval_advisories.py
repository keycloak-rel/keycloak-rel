#!/usr/bin/env python3
"""
Lists CVEs fixed by available package upgrades, filtered by each CVE's Red Hat severity.

Usage: oval_advisories.py <rootfs> <installed-file> <upgrades-file>

  rootfs          extracted image, only usr/lib/os-release is read (to pick the OVAL feed for the RHEL major version)
  installed-file  output of: rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
  upgrades-file   the new package lines printed by microdnf, e.g. "glibc-2.34-290.el9_9.x86_64  ubi-9-baseos-rpms  1.2 MB"

Prints each fixed CVE at Moderate or higher with the RHSA titles that reference it.

How the OVAL feed is structured (simplified):
  definition  one per advisory, with a tree of criteria (AND / OR) whose leaves are criterions
  criterion   points to a test
  test        "package X (object) must be older than version Y (state)"
"""
import bz2
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import namedtuple
from urllib.parse import urlencode

from rpmvercmp import compare_evr

Feed = namedtuple("Feed", "objects states tests definitions")
UPDATE_LINE = re.compile(
    r"^\s*\S+-[^-\s]+-[^-\s]+\.[A-Za-z0-9_]+\s+\S+-rpms\s+\d+(?:\.\d+)?\s+\S+\s*$"
)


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


def release_major(rootfs):
    """Returns the numeric major version from the image's os-release file."""
    with open(f"{rootfs}/usr/lib/os-release") as stream:
        values = dict(line.strip().split("=", 1) for line in stream if "=" in line)
    version = values["VERSION_ID"].strip('"')
    match = re.fullmatch(r"(\d+)(?:\.\d+)*", version)
    if not match:
        raise ValueError(f"Invalid VERSION_ID in image os-release: {version!r}")
    return match.group(1)


def parse_upgrade_output(output):
    """Extracts validated package rows from microdnf's 'Upgrading' section."""
    in_upgrading = False
    section_found = False
    upgrades = []
    for line in output.splitlines():
        if not in_upgrading:
            if line.strip() == "Upgrading:":
                if section_found:
                    raise ValueError("microdnf output contains multiple Upgrading sections")
                in_upgrading = True
                section_found = True
            continue
        if line and not line[0].isspace():
            break
        if not line.strip() or line.strip().startswith("replacing "):
            continue
        if not UPDATE_LINE.fullmatch(line):
            raise ValueError(f"Unexpected line in microdnf Upgrading section: {line!r}")
        upgrades.append(line.strip())
    if not section_found:
        if re.search(r"^Nothing to do\.$", output, re.MULTILINE):
            return []
        raise ValueError("microdnf output contains neither an Upgrading section nor 'Nothing to do.'")
    if not upgrades:
        raise ValueError("microdnf Upgrading section contains no package rows")
    return upgrades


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
    major = release_major(rootfs)
    url = f"https://security.access.redhat.com/data/oval/v2/RHEL{major}/rhel-{major}.oval.xml.bz2"
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            compressed = response.read()
        return ET.fromstring(bz2.decompress(compressed))
    except (OSError, EOFError, ET.ParseError) as error:
        raise RuntimeError(f"Unable to download or parse Red Hat OVAL feed {url}: {error}") from error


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
    """Returns applicable advisory titles mapped to the CVEs they address."""
    advisories = {}
    for definition in feed.definitions:
        criteria = next((c for c in definition if local_name(c.tag) == "criteria"), None)
        if criteria is not None and criteria_match(feed, criteria, packages) is True:
            metadata = next(c for c in definition if local_name(c.tag) == "metadata")
            title = next(c.text for c in metadata if local_name(c.tag) == "title")
            cves = {
                reference.get("ref_id")
                for reference in metadata
                if local_name(reference.tag) == "reference"
                and reference.get("source") == "CVE"
                and reference.get("ref_id")
            }
            if cves:
                advisories.setdefault(title, set()).update(cves)
    return advisories


def fixed_advisory_cves(installed_advisories, upgraded_advisories):
    """Returns CVEs removed from each applicable advisory by the available upgrades."""
    fixed = {}
    for title, cves in installed_advisories.items():
        for cve in cves - upgraded_advisories.get(title, set()):
            fixed.setdefault(cve, set()).add(title)
    return fixed


def fetch_medium_plus_cve_severities(cves):
    """Returns Red Hat's Medium-equivalent-or-higher severity for the specified CVEs."""
    severities = {}
    cve_ids = sorted(cves)
    for severity in ("moderate", "important", "critical"):
        for offset in range(0, len(cve_ids), 50):
            query = urlencode({"ids": ",".join(cve_ids[offset:offset + 50]), "severity": severity})
            url = f"https://access.redhat.com/hydra/rest/securitydata/cve.json?{query}"
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "keycloak-rel-cve-check"})
                with urllib.request.urlopen(request, timeout=30) as response:
                    records = json.loads(response.read())
            except (OSError, EOFError, json.JSONDecodeError) as error:
                raise RuntimeError(f"Unable to retrieve Red Hat CVE severity data from {url}: {error}") from error
            if not isinstance(records, list):
                raise RuntimeError(f"Unexpected response from Red Hat CVE severity API: {url}")
            for record in records:
                if not isinstance(record, dict) or not isinstance(record.get("CVE"), str):
                    raise RuntimeError(f"Unexpected CVE record from Red Hat severity API: {url}")
                if record["CVE"] not in cves or record.get("severity", "").lower() != severity:
                    raise RuntimeError(f"Unexpected CVE severity record from Red Hat API: {record!r}")
                severities[record["CVE"]] = severity.title()
    return severities


def main(rootfs, installed_file, upgrades_file):
    installed = read_installed(installed_file)
    upgraded = apply_upgrades(installed, open(upgrades_file).read().splitlines())
    feed = parse_feed(download_feed(rootfs))
    installed_advisories = applicable_advisories(feed, installed)
    upgraded_advisories = applicable_advisories(feed, upgraded)
    fixed = fixed_advisory_cves(installed_advisories, upgraded_advisories)
    severities = fetch_medium_plus_cve_severities(fixed)
    for cve in sorted(severities):
        titles = ", ".join(sorted(fixed[cve]))
        print(f"{cve} (CVE severity: {severities[cve]}): {titles}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--release-major":
        print(release_major(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--parse-updates":
        try:
            with open(sys.argv[2]) as stream:
                for upgrade in parse_upgrade_output(stream.read()):
                    print(upgrade)
        except ValueError as error:
            raise SystemExit(f"ERROR: {error}") from error
    elif len(sys.argv) == 4:
        main(*sys.argv[1:])
    else:
        raise SystemExit(
            "Usage: oval_advisories.py <rootfs> <installed-file> <upgrades-file> "
            "| --release-major <rootfs> | --parse-updates <microdnf-output>"
        )
