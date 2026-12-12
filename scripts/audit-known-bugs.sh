#!/usr/bin/env bash
# Audit: the ledger of `known_bug!` markers.
#
# `known_bug!(N, condition, "what should hold")` (crates/nlink/tests/
# common/known_bug.rs) is an assertion that is expected to fail while
# issue #N is open: the test around it passes, and fails as soon as the
# condition holds, telling whoever fixed #N to make it an `assert!`.
#
# This script lists every marker under crates/ as
#
#   #N  file:line  test
#
# and prints how many there are, so "what does the suite know to be
# broken" is one command (and one CI log) away. Listing is not failing:
# it exits 0. It exits 1 only for a marker whose first argument is not an
# issue number, because such a marker points nowhere.
#
# Not listed: comment lines, and the marker's own check in
# tests/integration/harness.rs, which uses issue 0 on purpose.
#
# Pure bash + POSIX awk; no toolchain step needed.

set -euo pipefail

ROOT="crates"
SELF_CHECK="crates/nlink/tests/integration/harness.rs"

if [[ ! -d "$ROOT" ]]; then
    echo "ERROR: $ROOT not found — run from repo root." >&2
    exit 2
fi

# One line per marker: "<first argument>\t<file>\t<line>\t<enclosing fn>".
# The first argument is on the marker's line, or, when rustfmt-style
# wrapping put the arguments on their own lines, on the next one.
markers=$(
    { grep -rl --include='*.rs' 'known_bug!(' "$ROOT" || true; } \
        | { grep -vxF "$SELF_CHECK" || true; } \
        | sort \
        | while IFS= read -r file; do
            awk -v FILE="$file" '
                function emit(arg, line) {
                    gsub(/^[ \t]+|[ \t]+$/, "", arg)
                    printf "%s\t%s\t%d\t%s\n", arg, FILE, line, fn
                }
                BEGIN { fn = "-" }
                /^[ \t]*\/\// { next }
                /^[ \t]*(pub(\([a-z]+\))?[ \t]+)?(async[ \t]+)?fn[ \t]+[A-Za-z_0-9]+/ {
                    name = $0
                    sub(/^.*fn[ \t]+/, "", name)
                    sub(/[^A-Za-z_0-9].*$/, "", name)
                    fn = name
                }
                pending {
                    arg = $0
                    sub(/,.*$/, "", arg)
                    emit(arg, pending)
                    pending = 0
                    next
                }
                /known_bug!\(/ {
                    rest = $0
                    sub(/^.*known_bug!\(/, "", rest)
                    if (rest ~ /^[ \t]*$/) { pending = FNR; next }
                    sub(/,.*$/, "", rest)
                    emit(rest, FNR)
                }
            ' "$file"
        done
)

if [[ -z "$markers" ]]; then
    echo "audit-known-bugs: 0 known_bug! markers."
    exit 0
fi

bad=$(printf '%s\n' "$markers" | awk -F'\t' '$1 !~ /^[1-9][0-9]*$/' || true)
good=$(printf '%s\n' "$markers" | awk -F'\t' '$1 ~ /^[1-9][0-9]*$/' | sort -t"$(printf '\t')" -k1,1n -k2,2 -k3,3n || true)

if [[ -n "$good" ]]; then
    printf '%s\n' "$good" | awk -F'\t' '{ printf "#%-5s %s:%s  %s\n", $1, $2, $3, $4 }'
fi

count=$(printf '%s\n' "$good" | grep -c . || true)
issues=$(printf '%s\n' "$good" | awk -F'\t' 'NF { print $1 }' | sort -u | grep -c . || true)
echo
echo "audit-known-bugs: $count known_bug! markers for $issues issues."
echo "Each passes while its bug is there and fails once it is fixed;"
echo "the PR that fixes #N turns its markers into assert!."

if [[ -n "$bad" ]]; then
    echo >&2
    echo "ERROR: known_bug! markers whose first argument is not an issue number:" >&2
    printf '%s\n' "$bad" | awk -F'\t' '{ printf "  %s:%s  (%s)  first argument: `%s`\n", $2, $3, $4, $1 }' >&2
    echo "Write known_bug!(<issue number>, <condition>, \"<what should hold>\")." >&2
    exit 1
fi
