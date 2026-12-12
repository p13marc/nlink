#!/usr/bin/env python3
"""Read the privileged lane's test report and hold it to what is on record.

    cargo nextest run -p nlink --profile ci --features …
    scripts/integration_report.py target/nextest/ci/junit.xml

A skipped test reports `ok`, so a suite can be green and not running. The
strict lists (NLINK_TEST_STRICT_MODULES, NLINK_TEST_STRICT_ROOT) turn the
skips the lane must never have into failures; this turns every other one
into a line someone wrote down. Each test that prints `Skipping test: …`
has to be in crates/nlink/tests/integration/CI_SKIPS.txt with its reason
(`host root`, `module ovpn`, `read-only /proc/sys`, or the message itself),
and each line there has to still skip. A new skip, a skip for a new reason,
and an entry whose test runs again all fail the job.

It also lists the `known_bug!` markers that are still present, and fails on
none of them: a marker whose bug is gone panics in its own test.

    --ledger <file>   the expected skips (default: CI_SKIPS.txt)
    --print-ledger    print the ledger this report would need, and exit 0

The report is nextest's JUnit file (the `ci` profile keeps the output of
passing tests in it: .config/nextest.toml). A plain `cargo test` log works
too, when it comes from `--test-threads=1 --nocapture`: that is what puts a
test's output after its own `test <name> ... ` line.
"""
import argparse
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEDGER = ROOT / "crates/nlink/tests/integration/CI_SKIPS.txt"
TEST = re.compile(r"^test (\S+) \.\.\. ?")
SKIP = re.compile(r"Skipping test: (.*)$")
KNOWN = re.compile(r"known bug #(\d+) still present: (.*)$")
# A skip's message, as the short reason the ledger records. A message none
# of these recognizes is its own reason.
REASONS = [
    (re.compile(r"^requires root in the initial user namespace"), "host root"),
    (re.compile(r"^kernel module '([^']+)' is not"), r"module \1"),
    (re.compile(r"^sysctl .* not writable"), "read-only /proc/sys"),
    (re.compile(r"^requires root$"), "root"),
]
RESULT = re.compile(r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored")


def reason(message):
    for pattern, short in REASONS:
        match = pattern.match(message)
        if match:
            return match.expand(short)
    return message


def read_junit(path):
    """(skips, known bugs, tests seen, totals) from nextest's JUnit report."""
    skips, known, seen = {}, [], set()
    passed = failed = ignored = 0
    for suite in ET.parse(path).getroot().iter("testsuite"):
        for case in suite.iter("testcase"):
            name = case.get("name")
            if case.find("skipped") is not None:
                # `#[ignore]`: it did not run, so it is neither.
                ignored += 1
                continue
            seen.add(name)
            if case.find("failure") is not None or case.find("error") is not None:
                failed += 1
            else:
                passed += 1
            output = "\n".join((case.findtext(tag) or "") for tag in ("system-out", "system-err"))
            for line in output.splitlines():
                skip = SKIP.search(line)
                if skip:
                    skips.setdefault(name, reason(skip.group(1).strip()))
                bug = KNOWN.search(line)
                if bug:
                    known.append((int(bug.group(1)), name, bug.group(2).strip()))
    return skips, known, seen, (passed, failed, ignored)


def read_report(path):
    with path.open("rb") as report:
        start = report.read(64).lstrip()
    return read_junit(path) if start.startswith(b"<") else read_log(path)


def read_log(path):
    """(skips, known bugs, tests seen, totals) from a libtest log."""
    skips, known, seen = {}, [], set()
    passed = failed = ignored = 0
    current = None
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.rstrip()
        match = TEST.match(line)
        if match:
            current = match.group(1)
            seen.add(current)
        elif line.startswith(("running ", "test result:")):
            totals = RESULT.match(line)
            if totals:
                passed += int(totals.group(1))
                failed += int(totals.group(2))
                ignored += int(totals.group(3))
            current = None
        skip = SKIP.search(line)
        if skip and current:
            skips.setdefault(current, reason(skip.group(1).strip()))
        bug = KNOWN.search(line)
        if bug:
            known.append((int(bug.group(1)), current or "?", bug.group(2).strip()))
    return skips, known, seen, (passed, failed, ignored)


def read_ledger(path):
    """test -> reason. Lines are `<test>\\t<reason>`; `#` starts a comment."""
    entries = {}
    if not path.exists():
        return entries
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        test, tab, message = line.partition("\t")
        test = test.strip()
        if not tab or not test or not message.strip():
            sys.exit(f"{path}:{number}: expected `<test><TAB><reason>`")
        if test in entries:
            sys.exit(f"{path}:{number}: {test} is listed twice")
        entries[test] = message.strip()
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", type=pathlib.Path)
    parser.add_argument("--ledger", type=pathlib.Path, default=LEDGER)
    parser.add_argument("--print-ledger", action="store_true")
    args = parser.parse_args()

    skips, known, seen, (passed, failed, ignored) = read_report(args.log)
    if args.print_ledger:
        for test in sorted(skips):
            print(f"{test}\t{skips[test]}")
        return
    if not seen:
        sys.exit(f"{args.log}: no test in it; a `cargo test` log must come from --test-threads=1 --nocapture")

    expected = read_ledger(args.ledger)
    ledger = args.ledger.relative_to(ROOT) if args.ledger.is_relative_to(ROOT) else args.ledger
    errors = []
    for test in sorted(skips):
        if test not in expected:
            errors.append(f"skipped, and not on record: {test}\n      {skips[test]}")
        elif expected[test] != skips[test]:
            errors.append(
                f"skipped for another reason: {test}\n      now:    {skips[test]}\n      ledger: {expected[test]}"
            )
    for test in sorted(expected):
        if test in skips:
            continue
        if test in seen:
            errors.append(f"on record as skipped, and it ran: {test}\n      remove its line from {ledger}")
        else:
            errors.append(f"on record as skipped, and no such test ran: {test}\n      remove its line from {ledger}")

    ran = passed - len(skips)
    print(f"integration: {passed} passed ({ran} ran, {len(skips)} skipped), {failed} failed, {ignored} ignored")
    if known:
        print(f"\n{len(known)} known bug marker(s) still present:")
        for issue, test, what in sorted(known):
            print(f"  #{issue:<5} {test}\n         {what}")
    if errors:
        print(f"\n{len(errors)} skip(s) do not match {ledger}:", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        print(
            "\nA skipped test reports `ok`. Make the test run in this lane (a module goes in the\n"
            "guard step and NLINK_TEST_STRICT_MODULES), or put the skip on record with its message:\n"
            "  scripts/integration_report.py <log> --print-ledger",
            file=sys.stderr,
        )
        sys.exit(1)
    print(f"every skip is on record in {ledger}")


if __name__ == "__main__":
    main()
