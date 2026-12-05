#!/usr/bin/env bash
# Release build of the `enctree` binary for one target.
#
#   scripts/release/build.sh <target-triple>
#
# Builds `--release --locked` with the default features and the `[profile.release]` of
# Cargo.toml, and prints the path of the built binary on stdout (the last line). The
# target's standard library must be installed (`rustup target add <target-triple>`).
#
# enctree has no C dependencies, so the binaries stand alone:
#   - Linux is `*-linux-musl`, fully static, and runs on any distribution;
#   - Windows links the C runtime statically, so no Visual C++ redistributable is needed;
#   - macOS links only the system frameworks.
#
# Environment: CARGO_TARGET_DIR is honoured.
set -euo pipefail

target="${1:?usage: scripts/release/build.sh <target-triple>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
target_dir="${CARGO_TARGET_DIR:-$root/target}"

cd "$root"
case "$target" in
    *-windows-msvc | *-linux-musl*)
        # An environment variable replaces the rustflags of any cargo configuration, so keep
        # what the caller set.
        export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"
        ;;
esac
echo "building $target (cargo build)" >&2
cargo build --release --locked --target "$target" >&2

exe=enctree
case "$target" in
    *-windows-*) exe=enctree.exe ;;
esac
binary="$target_dir/$target/release/$exe"
if [[ ! -f "$binary" ]]; then
    echo "error: expected binary not found: $binary" >&2
    exit 1
fi
echo "$binary"
