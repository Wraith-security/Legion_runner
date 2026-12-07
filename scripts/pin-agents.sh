#!/usr/bin/env bash
# Pin the agent builds the action runs to a release: download each asset from
# the given tag, hash it, and write action/agents.json. Review the diff, then
# commit it with the change that needs the new agents.
#
#   scripts/pin-agents.sh v1.3.0
#
# The x86_64 builds (legionr-bpf, legionr-fim) are required. The arm64 builds
# (legionr-bpf-arm64, legionr-fim-arm64) are pinned when the release has them;
# releases before arm64 support do not, and arm64 machines then run without
# the agents, as before.
set -euo pipefail
tag="${1:?usage: scripts/pin-agents.sh <tag, e.g. v1.3.0>}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a release tag: $tag" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
base="https://github.com/Wraith-security/legion_runner/releases/download/${tag}"
entries=()
for a in legionr-bpf legionr-fim legionr-bpf-arm64 legionr-fim-arm64; do
    if curl -fsSL -o "$tmp/$a" "$base/$a"; then
        h="$(sha256sum "$tmp/$a" | cut -c1-64)"
        echo "$a $h"
        entries+=("    \"$a\": \"$h\"")
    elif [[ "$a" == *-arm64 ]]; then
        echo "$a not in ${tag}: not pinned"
    else
        echo "required asset $a missing from ${tag}" >&2
        exit 1
    fi
done
{
    printf '{\n  "release": "%s",\n  "assets": {\n' "$tag"
    for i in "${!entries[@]}"; do
        sep=","; [ "$i" -eq $((${#entries[@]} - 1)) ] && sep=""
        printf '%s%s\n' "${entries[$i]}" "$sep"
    done
    printf '  }\n}\n'
} > "$root/action/agents.json"
echo "wrote action/agents.json for ${tag}"
