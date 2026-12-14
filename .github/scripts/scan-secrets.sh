#!/bin/bash -e

# Fails when Trivy's secret scanner finds a secret in the container, so nothing is published that contains one.
# Scans every platform of the multi-arch image in the OCI archive that the build job exported, which is what gets published.
# Usage: scan-secrets.sh <oci-archive> [platform...]

ARCHIVE=${1:?OCI archive is missing}
shift
PLATFORMS=${*:-linux/amd64 linux/arm64 linux/ppc64le}

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/../tools.env"

TMP=$(mktemp -d -t kc-secret-scan-XXXX)
trap 'rm -rf "$TMP"' EXIT

# Not installed via aquasecurity/trivy-action; the pinned release is verified by its checksum instead.
curl -sSfL -o "$TMP/trivy.tar.gz" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
echo "$TRIVY_SHA256  $TMP/trivy.tar.gz" | sha256sum -c -
tar xzf "$TMP/trivy.tar.gz" -C "$TMP" trivy

# Trivy reads an OCI layout directory, not the archive.
mkdir "$TMP/image"
tar xf "$ARCHIVE" -C "$TMP/image"

for PLATFORM in $PLATFORMS; do
    echo "Scanning $PLATFORM"
    "$TMP/trivy" image --quiet --scanners secret --offline-scan --exit-code 1 --skip-version-check --disable-telemetry --input "$TMP/image" --platform "$PLATFORM"
done

echo "No secrets found in $ARCHIVE"
