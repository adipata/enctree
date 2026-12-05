#!/usr/bin/env bash
# Smoke test of a built `enctree` binary: it starts on this machine and reports the
# expected version. The interface itself needs a terminal, so it is covered by the test
# suite (`cargo test`), not here.
#
#   scripts/release/smoke.sh <binary> [<version>]
set -euo pipefail

binary="${1:?usage: scripts/release/smoke.sh <binary> [<version>]}"
version="${2:-}"

[[ -f "$binary" ]] || { echo "error: no such file: $binary" >&2; exit 1; }

# Windows prints CRLF line ends.
reported="$("$binary" --version | tr -d '\r')"
echo "--version: $reported"
if [[ -n "$version" && "$reported" != "enctree $version" ]]; then
    echo "error: expected 'enctree $version'" >&2
    exit 1
fi

help="$("$binary" --help | tr -d '\r')"
if [[ "$help" != *"Usage: enctree"* ]]; then
    echo "error: --help does not print the usage line" >&2
    exit 1
fi
echo "--help: ok"
