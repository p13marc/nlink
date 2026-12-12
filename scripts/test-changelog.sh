#!/usr/bin/env bash
# Self-test for scripts/changelog.py: the fragment checks, the pull-request
# rule (source changed, so a fragment is owed), and the assembly into
# CHANGELOG.md. Runs in a throwaway repository.
set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)/changelog.py
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fails=0
ok()   { echo "  ok: $1"; }
bad()  { echo "  FAIL: $1"; fails=$((fails + 1)); }
expect_pass() { if "${@:2}" >/dev/null 2>&1; then ok "$1"; else bad "$1 (expected success)"; fi; }
expect_fail() { if "${@:2}" >/dev/null 2>&1; then bad "$1 (expected failure)"; else ok "$1"; fi; }

cd "$TMP"
git init -q -b master .
git config user.email test@example.invalid
git config user.name test
mkdir -p scripts crates/nlink/src changelog.d
cp "$SRC" scripts/changelog.py
printf '# Changelog\n\n## [Unreleased]\n\n- An entry written the old way.\n\n### Fixed\n\n- An older fix.\n\n## [0.1.0] - 2026-01-01\n\n- First.\n' > CHANGELOG.md
echo 'pub fn a() {}' > crates/nlink/src/lib.rs
git add -A && git commit -qm base
cl() { python3 scripts/changelog.py "$@"; }

echo "fragment checks"
expect_pass "an empty tree is fine" cl check
mkdir -p changelog.d/fixed changelog.d/added changelog.d/internal
printf -- '- **Second fix.** Detail\n  wrapped (#20).\n' > changelog.d/fixed/20-second.md
printf -- '- **First fix.** (#3)\n' > changelog.d/fixed/3-first.md
printf -- '- **A feature.**\n' > changelog.d/added/feature.md
expect_pass "well-formed fragments pass" cl check
printf '### Fixed\n- x\n' > changelog.d/fixed/bad.md
expect_fail "a heading in a fragment is refused" cl check
printf 'no bullet\n' > changelog.d/fixed/bad.md
expect_fail "a fragment that is not a bullet is refused" cl check
rm changelog.d/fixed/bad.md
mkdir changelog.d/misc && echo '- x' > changelog.d/misc/x.md
expect_fail "an unknown category is refused" cl check
rm -r changelog.d/misc
echo '- x' > changelog.d/Fixed_Thing.md
expect_fail "a fragment outside a category is refused" cl check
rm changelog.d/Fixed_Thing.md

echo "pull-request rule"
git add -A && git commit -qm fragments
git switch -qc no-fragment master
echo 'pub fn b() {}' >> crates/nlink/src/lib.rs && git commit -qam src
expect_fail "source changed, no fragment" cl check --base master
printf -- '- **A feature.** Reworded.\n' > changelog.d/added/feature.md && git commit -qam reword
expect_fail "editing another change's fragment is not an announcement" cl check --base master
printf -- '- **b.**\n' > changelog.d/added/b.md && git add -A && git commit -qm frag
expect_pass "source changed, fragment added" cl check --base master
git switch -qc internal master
echo 'pub fn c() {}' >> crates/nlink/src/lib.rs
echo 'A rename; nothing public moved.' > changelog.d/internal/rename.md
git add -A && git commit -qm internal
expect_pass "source changed, internal fragment says why" cl check --base master
git switch -qc docs-only master
echo note > NOTES.txt && git add -A && git commit -qm notes
expect_pass "no source changed, nothing owed" cl check --base master
git switch -q master

echo "assembly"
mkdir -p changelog.d/breaking changelog.d/internal
echo 'A rename; nothing public moved.' > changelog.d/internal/rename.md
printf -- '- **A break.**\n' > changelog.d/breaking/1-break.md
[[ "$(cl count)" == 4 ]] && ok "count leaves internal fragments out" || bad "count: $(cl count)"
out=$(cl assemble)
[[ "$out" == *"### Fixed"*"First fix"*"Second fix"*"### Added"*"A feature"* ]] \
    && ok "sections in release order, entries in issue order" || bad "assemble order: $out"
[[ "$out" != *"rename"* ]] && ok "internal fragments are not published" || bad "internal leaked"
cl assemble --write >/dev/null
body=$(awk '/^## \[Unreleased\]$/{f=1; next} f && /^## \[/{exit} f' CHANGELOG.md)
[[ "$body" == *"An older fix."*"First fix"*"Second fix"*"### Added"* ]] \
    && ok "entries join an existing heading; a new heading is appended" || bad "merged body: $body"
[[ "$body" == *"### Breaking Changes"*"A break."*"### Fixed"* ]] \
    && ok "a new heading goes before the ones a release lists later" || bad "heading order: $body"
[[ "$body" != *"rename"* ]] && ok "an internal fragment is dropped, not written" || bad "internal written"
[[ "$body" == *"old way"* ]] && ok "what was already there stays" || bad "old entry lost"
grep -q '^## \[0.1.0\]' CHANGELOG.md && ok "earlier releases untouched" || bad "release heading lost"
[[ -z "$(find changelog.d -name '*.md' ! -name README.md 2>/dev/null)" ]] && ok "fragments are removed" || bad "fragments left"
[[ "$(cl count)" == 0 ]] && ok "count is 0 afterwards" || bad "count"

if (( fails )); then echo "$fails check(s) failed"; exit 1; fi
echo "changelog self-test: all passed"
