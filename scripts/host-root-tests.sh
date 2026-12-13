#!/usr/bin/env bash
# scripts/host-root-tests.sh — run, as host root, the tests the privileged
# CI lane skips for want of it (#1022).
#
# The lane is a rootless container. The kernel checks a few operations
# against the initial user namespace whatever the container was granted:
# the /etc overlay and /sys remount of a spawned process, a TC police rate
# table, a WireGuard device, loading BPF. Those tests skip there
# (`require_host_root!`), each on a `host root` line of
# crates/nlink/tests/integration/CI_SKIPS.txt, and nothing in CI runs them:
# the WireGuard declarative layer among them.
#
# This runs exactly those, through sudo, which must be root in the initial
# user namespace (a host or a VM, not a container), with
# NLINK_TEST_STRICT_HOST_ROOT=1 so that a host-root skip is a failure. The
# features are the lane's, read from .forgejo/workflows/integration.yml.
# scripts/cut-release.sh runs it before a cut.
#
# Usage: scripts/host-root-tests.sh [--list]
#   --list   print the tests, run nothing
#
#   exit 0  every one ran and passed
#   exit 1  a test failed, skipped, or is no longer in the suite
#   exit 2  it cannot run here (no sudo, no cargo-nextest, no ledger)
set -euo pipefail
cd "$(dirname "$0")/.."

LEDGER=crates/nlink/tests/integration/CI_SKIPS.txt
WORKFLOW=.forgejo/workflows/integration.yml

[[ -f $LEDGER ]] || { echo "host-root-tests: no $LEDGER" >&2; exit 2; }
mapfile -t TESTS < <(awk -F'\t' '!/^#/ && NF >= 2 && $2 ~ /^host root/ { print $1 }' "$LEDGER")
(( ${#TESTS[@]} > 0 )) || { echo "host-root-tests: no \`host root\` line in $LEDGER" >&2; exit 2; }

if [[ ${1:-} == --list ]]; then
    printf '%s\n' "${TESTS[@]}"
    exit 0
fi
[[ $# -eq 0 ]] || { echo "usage: scripts/host-root-tests.sh [--list]" >&2; exit 2; }

# The lane's nextest command, its `\` continuations joined, wherever
# `--features` sits in it.
FEATURES=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$WORKFLOW" \
    | grep -oE 'cargo nextest run -p nlink .*--features[ =][a-z_,]+' \
    | grep -oE '[a-z_,]+$' | head -n1 || true)
[[ -n $FEATURES ]] || { echo "host-root-tests: no nextest --features line in $WORKFLOW" >&2; exit 2; }
cargo nextest --version >/dev/null 2>&1 || { echo "host-root-tests: cargo-nextest is not installed" >&2; exit 2; }

filter=$(printf 'test(=%s) | ' "${TESTS[@]}")
filter=${filter% | }
log=$(mktemp)
trap 'rm -f "$log"' EXIT

echo "host-root-tests: ${#TESTS[@]} tests from $LEDGER, as host root, features $FEATURES"
# Build first, as the caller: a cold build can outlast sudo's timestamp,
# and the runner's `sudo -E` would then prompt inside nextest.
cargo nextest run -p nlink --test integration --profile ci --features "$FEATURES" --no-run \
    || { echo "host-root-tests: the integration tests do not build" >&2; exit 1; }
sudo -n true 2>/dev/null || { echo "host-root-tests: needs sudo without a password prompt (run 'sudo -v' first)" >&2; exit 2; }
if [[ "$(sudo -n cat /proc/self/uid_map | awk '{ print $1, $2, $3 }')" != "0 0 4294967295" ]]; then
    echo "host-root-tests: sudo here is not root in the initial user namespace (a container?)" >&2
    exit 2
fi
status=0
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='sudo -E' NLINK_TEST_STRICT_HOST_ROOT=1 \
    cargo nextest run -p nlink --test integration --profile ci --features "$FEATURES" \
    --success-output final --no-fail-fast -E "$filter" 2>&1 | tee "$log" || status=$?

# A ledger line whose test was renamed or removed matches nothing: say so.
missing=()
for t in "${TESTS[@]}"; do
    grep -qE "(PASS|FAIL|SIGSEGV|SIGABRT|TIMEOUT).* nlink::integration $t\$" "$log" || missing+=("$t")
done
if (( ${#missing[@]} )); then
    echo "host-root-tests: not in the suite, or never ran:" >&2
    printf '  %s\n' "${missing[@]}" >&2
    status=1
fi
if grep -q 'Skipping test:' "$log"; then
    echo "host-root-tests: these skipped:" >&2
    grep 'Skipping test:' "$log" | sort -u | sed 's/^/  /' >&2
    status=1
fi
(( status == 0 )) && echo "host-root-tests: all ${#TESTS[@]} ran and passed"
exit $(( status == 0 ? 0 : 1 ))
