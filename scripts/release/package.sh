#!/usr/bin/env bash
# Package a release binary.
#
#   scripts/release/package.sh <binary> <target> <version> <out-dir>
#
# Writes <out-dir>/enctree-<version>-<target>.tar.gz (Linux, macOS; keeps the executable
# bit) or <out-dir>/enctree-<version>-<target>.zip (Windows), holding one directory
# enctree-<version>-<target>/ with the binary, and LICENSE when the repository has one.
# Prints the archive path.
set -euo pipefail

usage="usage: scripts/release/package.sh <binary> <target> <version> <out-dir>"
binary="${1:?$usage}"
target="${2:?$usage}"
version="${3:?$usage}"
out="${4:?$usage}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

[[ -f "$binary" ]] || { echo "error: no such file: $binary" >&2; exit 1; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"

name="enctree-$version-$target"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
case "$target" in
    *-windows-*) exe=enctree.exe ;;
    *) exe=enctree ;;
esac
cp "$binary" "$stage/$name/$exe"
chmod 755 "$stage/$name/$exe"
if [[ -f "$root/LICENSE" ]]; then
    cp "$root/LICENSE" "$stage/$name/LICENSE"
fi

case "$target" in
    *-windows-*)
        archive="$out/$name.zip"
        rm -f "$archive"
        if command -v 7z > /dev/null; then
            (cd "$stage" && 7z a -tzip -bd "$archive" "$name" > /dev/null)
        else
            (cd "$stage" && zip -q -r "$archive" "$name")
        fi
        ;;
    *)
        archive="$out/$name.tar.gz"
        (cd "$stage" && tar -czf "$archive" "$name")
        ;;
esac
echo "$archive"
