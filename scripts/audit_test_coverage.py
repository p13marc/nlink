#!/usr/bin/env python3
"""Every public async fn is named by an integration test, or is on record.

    scripts/audit_test_coverage.py            the gate
    scripts/audit_test_coverage.py --report   untested functions, by file
    scripts/audit_test_coverage.py --prune    drop baseline lines that are done

A `pub async fn` in crates/nlink/src talks to the kernel, and only a test
that calls it against a kernel says it works. The December 2026 review
found 65 bugs, most of them in methods no test under crates/nlink/tests/
named at all. This is the ratchet on that number: 402 of 727 functions
when the gate landed (the baseline's first length).

"Named" is a word match on the function's name in the code of any file
under crates/nlink/tests/. It cannot prove a test is good; it can prove
there is none. A name shared by two types is covered when either is tested.
Comment lines do not count: a test comment that said "reload" covered
devlink's `reload`, and ten other methods were covered by prose alone.

scripts/audit-test-coverage.baseline lists what had no test when the gate
landed, as `<file>::<fn>`. The gate fails when:

  - a public async fn has no test and is not in the baseline: write the test
    (a new method lands with one), or, for what only hardware can run, add
    the line with a `# reason`;
  - a baseline line is covered now, or names a function that is gone: remove
    the line (`--prune`), so the number only goes down.
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/nlink/src"
TESTS = ROOT / "crates/nlink/tests"
BASELINE = ROOT / "scripts/audit-test-coverage.baseline"
FN = re.compile(r"^\s*pub async fn ([a-z_][a-z0-9_]*)", re.M)
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
COMMENT = re.compile(r"^\s*//.*$", re.M)
HEADER = """\
# Public async functions that no file under crates/nlink/tests/ names.
# scripts/audit_test_coverage.py reads this; see its header.
#
# This is debt, not an allowlist: a line leaves when its function gets a
# test (`--prune` removes it), and no line is added for new code. The one
# exception is what only hardware can run: `<file>::<fn>  # reason`.
"""


def declared():
    """(file, fn) for every `pub async fn` in the library, sorted."""
    found = set()
    for path in SRC.rglob("*.rs"):
        rel = path.relative_to(ROOT).as_posix()
        for match in FN.finditer(path.read_text()):
            found.add((rel, match.group(1)))
    return sorted(found)


def named_in_tests():
    words = set()
    for path in TESTS.rglob("*.rs"):
        words.update(WORD.findall(COMMENT.sub("", path.read_text())))
    return words


def read_baseline():
    """entry -> the line as written (with its reason, if any)."""
    entries = {}
    if not BASELINE.exists():
        return entries
    for raw in BASELINE.read_text().splitlines():
        entry = raw.split("#", 1)[0].strip()
        if entry:
            entries[entry] = raw.rstrip()
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--report", action="store_true")
    mode.add_argument("--prune", action="store_true")
    mode.add_argument("--init", action="store_true", help="write the baseline from scratch (once)")
    args = parser.parse_args()

    functions = declared()
    words = named_in_tests()
    untested = [f"{file}::{name}" for file, name in functions if name not in words]
    names = {name for _, name in functions}
    baseline = read_baseline()

    if args.init:
        if baseline:
            sys.exit(f"{BASELINE.relative_to(ROOT)} exists; --prune removes what is done, nothing adds")
        BASELINE.write_text(HEADER + "\n" + "\n".join(untested) + "\n")
        print(f"wrote {len(untested)} entries")
        return

    if args.report:
        by_file = {}
        for entry in untested:
            file, _, name = entry.partition("::")
            by_file.setdefault(file, []).append(name)
        for file, fns in sorted(by_file.items(), key=lambda item: (-len(item[1]), item[0])):
            print(f"{len(fns):4}  {file}: {', '.join(fns)}")
        print(f"\n{len(untested)} of {len(functions)} public async fns ({len(names)} names) have no integration test")
        return

    current = set(untested)
    new = [entry for entry in untested if entry not in baseline]
    stale = [entry for entry in baseline if entry not in current]

    if args.prune:
        if stale:
            kept = [line for line in BASELINE.read_text().splitlines() if line.split("#", 1)[0].strip() not in stale]
            BASELINE.write_text("\n".join(kept) + "\n")
        print(f"removed {len(stale)} line(s); {len(baseline) - len(stale)} left")
        if new:
            print(f"{len(new)} function(s) still need a test; --prune does not add them", file=sys.stderr)
            sys.exit(1)
        return

    if new:
        print(f"{len(new)} public async fn(s) with no integration test:", file=sys.stderr)
        for entry in new:
            print(f"  {entry}", file=sys.stderr)
        print(
            "\nNo file under crates/nlink/tests/ names them. Add a test that calls each against\n"
            "a kernel (crates/nlink/tests/integration/). Only what needs hardware goes in\n"
            f"{BASELINE.relative_to(ROOT)}, with a `# reason`.",
            file=sys.stderr,
        )
    if stale:
        print(f"\n{len(stale)} baseline line(s) are done or gone:", file=sys.stderr)
        for entry in stale:
            print(f"  {entry}", file=sys.stderr)
        print("\nRemove them: scripts/audit_test_coverage.py --prune", file=sys.stderr)
    if new or stale:
        sys.exit(1)
    excused = sum(1 for line in baseline.values() if "#" in line)
    print(
        f"test coverage: {len(functions) - len(untested)} of {len(functions)} public async fns are named "
        f"by a test; {len(untested)} in the baseline ({excused} with a reason)"
    )


if __name__ == "__main__":
    main()
