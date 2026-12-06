#!/usr/bin/env bash
# Print the release version: the `[package] version` of Cargo.toml, which is what
# `enctree --version` reports.
#
#   scripts/release/version.sh            → prints e.g. `0.1.0`
#   scripts/release/version.sh v0.1.0     → also checks that the git tag is `v<version>`
#   scripts/release/version.sh --github-output [<tag>]
#                                         → appends `version=<version>` to $GITHUB_OUTPUT
#
# Exits non-zero when the version cannot be read, Cargo.lock records a different version
# for the package, or the tag does not match it.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

github_output=0
if [[ "${1:-}" == "--github-output" ]]; then
    github_output=1
    shift
fi
tag="${1:-}"

# The first `version = "…"` line inside the [package] table.
version="$(
    awk '
        /^\[/ { in_pkg = ($0 == "[package]"); next }
        in_pkg && /^version[[:space:]]*=/ {
            line = $0
            sub(/^version[[:space:]]*=[[:space:]]*"/, "", line)
            sub(/".*$/, "", line)
            print line
            exit
        }
    ' "$root/Cargo.toml"
)"

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]; then
    echo "error: cannot read [package] version from $root/Cargo.toml (got '$version')" >&2
    exit 1
fi

# Cargo.lock records the package's own version too, and the release build is `--locked`,
# so a version bump that left Cargo.lock behind fails there. Say so here, where it is cheap.
if [[ -f "$root/Cargo.lock" ]]; then
    locked="$(
        awk '
            /^\[\[package\]\]/ { in_self = 0; next }
            /^name = "enctree"$/ { in_self = 1; next }
            in_self && /^version = / {
                line = $0
                sub(/^version = "/, "", line)
                sub(/".*$/, "", line)
                print line
                exit
            }
        ' "$root/Cargo.lock"
    )"
    if [[ "$locked" != "$version" ]]; then
        echo "error: Cargo.lock has enctree ${locked:-(missing)} but Cargo.toml has $version;" \
            "run 'cargo update --workspace' (or any cargo build) and commit Cargo.lock" >&2
        exit 1
    fi
fi

if [[ -n "$tag" && "$tag" != "v$version" ]]; then
    echo "error: tag '$tag' does not match the package version $version (expected 'v$version')" >&2
    exit 1
fi

if [[ "$github_output" == 1 ]]; then
    echo "version=$version" >> "${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
fi
echo "$version"
