#!/usr/bin/env bash
set -euo pipefail

ROOT="$1"
if [[ -z "$ROOT" ]]; then
    ROOT="."
fi
cd "$ROOT"

LOCK_SNAPSHOT="$(mktemp)"
cp Cargo.lock "$LOCK_SNAPSHOT"
cleanup() {
    cp "$LOCK_SNAPSHOT" Cargo.lock
    rm -f "$LOCK_SNAPSHOT"
}
trap cleanup EXIT

if cargo check --locked -p xenia-ledger --target wasm32-unknown-unknown; then
    exit 0
else
    locked_status=$?
fi

echo "LOCKED_WASM_CHECK_FAILED: running a diagnostic resolution without --locked."
echo "The diagnostic is temporary: Cargo.lock is restored before this script exits."
diagnostic_status=0
cargo check -p xenia-ledger --target wasm32-unknown-unknown || diagnostic_status=$?

echo "LOCKFILE_DIAGNOSTIC_DIFF_BEGIN"
diff -u "$LOCK_SNAPSHOT" Cargo.lock || true
echo "LOCKFILE_DIAGNOSTIC_DIFF_END"
echo "LOCKED_WASM_CHECK_EXIT=$locked_status"
echo "UNLOCKED_DIAGNOSTIC_EXIT=$diagnostic_status"

# An unlocked success is not a pass: the committed lockfile did not reproduce
# the selected dependency graph, so retain the original failure.
exit "$locked_status"
