#!/bin/bash -e

# Lists the tools pinned in .github/tools.env that are behind their latest release, and with --issues opens one issue per tool and version.
# A release younger than 7 days is skipped.
# Usage: tool-updates.sh [--issues]

ISSUES=false
case "${1:-}" in
    '') ;;
    --issues) ISSUES=true ;;
    *) echo "Usage: $0 [--issues]" >&2; exit 2 ;;
esac

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/../tools.env"

COOLDOWN_DAYS=7
NOW=$(date +%s)
BEHIND=0

check() {
    local tool=$1 repo=$2 pinned=$3
    local release tag published version age_days title body
    release=$(gh api "repos/$repo/releases/latest")
    tag=$(jq -r .tag_name <<< "$release")
    published=$(jq -r .published_at <<< "$release")
    version=${tag#v}
    [ "$version" != "$pinned" ] || return 0
    age_days=$(( (NOW - $(date -d "$published" +%s)) / 86400 ))
    [ "$age_days" -ge "$COOLDOWN_DAYS" ] || return 0
    echo "$tool $pinned -> $version"
    BEHIND=$((BEHIND + 1))
    $ISSUES || return 0
    title="Update $tool to $version"
    if gh issue list --state open --search "in:title \"$title\"" --json title -q '.[].title' | grep -qxF "$title"; then
        return 0
    fi
    body="$tool is pinned at $pinned in \`.github/tools.env\`, and [$version](https://github.com/$repo/releases/tag/$tag) has been out for $age_days days.
Update the version in \`.github/tools.env\` together with its checksum."
    gh issue create --title "$title" --body "$body" > /dev/null
}

check trivy aquasecurity/trivy "$TRIVY_VERSION"

echo "$BEHIND tool(s) behind their latest release"
