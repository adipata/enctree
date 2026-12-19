#!/usr/bin/env bash
# Runs tests/r2_live.rs against a real r2 (https://github.com/adipata/r2).
#
#   scripts/r2-live-test.sh /path/to/r2/checkout [port]
#
# r2 only starts its API from an interactive terminal, so it runs under a
# pseudo-terminal (scripts/r2-pty.py) that answers its cursor position
# query. The keys are made in r2's memory provider and are gone when it
# ends. Linux and macOS; needs cargo and python3.
set -euo pipefail

r2_dir=${1:?usage: $0 /path/to/r2/checkout [port]}
port=${2:-17272}
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)

(cd "$r2_dir" && cargo build -p r2-cli)

cat > "$work/commands" <<COMMANDS
generate mem ec curve=p256 --label ca
generate mem ec curve=p384 --label mid
generate mem ec curve=p521 --label big
generate mem rsa size=2048 --label rsa
generate mem ec curve=ed25519 --label ed
generate mem ec curve=ed448 --label gold
generate mem generic size=256 --label mac
api start :$port
COMMANDS

python3 "$here/scripts/r2-pty.py" "$r2_dir/target/debug/r2" "$work/commands" "$work/log" &
r2_pid=$!
trap 'echo "@quit" >> "$work/commands"; sleep 1; kill "$r2_pid" 2>/dev/null || true; rm -rf "$work"' EXIT

# Until the API answers.
for _ in $(seq 60); do
    if curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$port/v1/keys"; then
        break
    fi
    sleep 1
done

cd "$here"
ENCTREE_R2_URL="http://127.0.0.1:$port" cargo test --test r2_live -- --ignored --nocapture
