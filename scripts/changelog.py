#!/usr/bin/env python3
"""Changelog fragments: one file per change under changelog.d/, so two open
pull requests never edit the same lines of CHANGELOG.md.

    scripts/changelog.py new fixed 926-rule-delete     create a fragment
    scripts/changelog.py check [--base origin/master]  CI gate
    scripts/changelog.py assemble [--write]            what the release gets
    scripts/changelog.py count                         fragments waiting

`check` validates every fragment. With `--base`, it also fails when the
commits since the merge base change library or binary source and add no
fragment (editing one that is already there does not count). `assemble` prints the sections the fragments make; `--write` moves
them into CHANGELOG.md's [Unreleased] and deletes the fragment files, which
is what scripts/cut-release.sh does before it promotes the section.

See changelog.d/README.md for the layout.
"""
import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FRAGMENTS = ROOT / "changelog.d"
CHANGELOG = ROOT / "CHANGELOG.md"

# Directory name -> section heading, in the order a release lists them.
# `internal` fragments say why a source change has nothing to announce; they
# are checked and then dropped.
CATEGORIES = {
    "breaking": "Breaking Changes",
    "fixed": "Fixed",
    "added": "Added",
    "changed": "Changed",
    "docs": "Documentation",
    "internal": None,
}
NAME = re.compile(r"^(?:(\d+)-)?[a-z0-9][a-z0-9-]*\.md$")
# A change under one of these needs a fragment.
SOURCE = re.compile(r"^(crates/[^/]+/src/|bins/[^/]+/src/)")
UNRELEASED = "## [Unreleased]"


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)


def fragments():
    """Every fragment as (category, path), sorted by issue number then name."""
    found = []
    if not FRAGMENTS.is_dir():
        return found
    for category in CATEGORIES:
        directory = FRAGMENTS / category
        if not directory.is_dir():
            continue
        for path in directory.iterdir():
            if path.name != ".gitkeep":
                found.append((category, path))

    def order(item):
        match = NAME.match(item[1].name)
        number = int(match.group(1)) if match and match.group(1) else 1 << 30
        return (list(CATEGORIES).index(item[0]), number, item[1].name)

    return sorted(found, key=order)


def problems():
    """What is wrong with the fragment tree, as a list of messages."""
    out = []
    if not FRAGMENTS.is_dir():
        return out
    for entry in sorted(FRAGMENTS.iterdir()):
        if entry.is_dir() and entry.name not in CATEGORIES:
            out.append(f"{entry.relative_to(ROOT)}/: not a category ({', '.join(CATEGORIES)})")
        elif entry.is_file() and entry.name != "README.md":
            out.append(f"{entry.relative_to(ROOT)}: a fragment goes in a category directory")
    for category, path in fragments():
        rel = path.relative_to(ROOT)
        if not path.is_file() or not NAME.match(path.name):
            out.append(f"{rel}: name a fragment `<issue>-<slug>.md` or `<slug>.md`, lower case")
            continue
        text = path.read_text()
        lines = text.splitlines()
        if not text.strip():
            out.append(f"{rel}: empty")
            continue
        if not text.endswith("\n"):
            out.append(f"{rel}: no newline at the end")
        if category == "internal":
            continue
        if not lines[0].startswith("- "):
            out.append(f"{rel}: the first line starts a bullet (`- **What changed.** …`)")
        for number, line in enumerate(lines, 1):
            if line.startswith("#"):
                out.append(f"{rel}:{number}: no headings in a fragment; the directory is the section")
            elif line and not line.startswith(("- ", "  ")):
                out.append(f"{rel}:{number}: continue a bullet with two spaces, or start one with `- `")
    return out


def changed_since(base):
    """(status, path) for every file the commits since the merge base change."""
    if git("rev-parse", "--verify", "--quiet", base).returncode != 0:
        remote, _, branch = base.partition("/")
        git("fetch", "--quiet", remote, f"+refs/heads/{branch}:refs/remotes/{remote}/{branch}")
    diff = git("diff", "--name-status", "--no-renames", f"{base}...HEAD")
    if diff.returncode != 0:
        sys.exit(f"changelog: cannot diff against {base}: {diff.stderr.strip()}")
    return [tuple(line.split("\t", 1)) for line in diff.stdout.splitlines() if "\t" in line]


def cmd_check(args):
    found = problems()
    if args.base:
        changed = changed_since(args.base)
        source = [p for s, p in changed if SOURCE.match(p)]
        announced = [
            p for s, p in changed
            if (s in ("A", "M") and p == "CHANGELOG.md")
            or (s == "A" and re.match(r"^changelog\.d/[^/]+/[^/]+\.md$", p))
        ]
        if source and not announced:
            shown = "".join(f"\n    {p}" for p in source[:5])
            more = f"\n    … and {len(source) - 5} more" if len(source) > 5 else ""
            found.append(
                "this change touches source and adds no changelog fragment:"
                f"{shown}{more}\n"
                "  Add one: scripts/changelog.py new <category> <issue>-<slug>\n"
                "  Nothing a user would see? Say why in changelog.d/internal/<slug>.md."
            )
    for message in found:
        print(f"changelog: {message}", file=sys.stderr)
    if found:
        sys.exit(1)
    print(f"changelog: {len(fragments())} fragment(s), all well formed")


def sections():
    """Heading -> the fragments' text, in release order. `internal` is dropped."""
    out = {}
    for category, path in fragments():
        heading = CATEGORIES[category]
        if heading is None:
            continue
        out.setdefault(heading, []).append(path.read_text().rstrip("\n"))
    return out


def merged(changelog, new):
    """`changelog` with `new` (heading -> entries) folded into [Unreleased].

    Entries join a `### Heading` the section already has. A heading it does
    not have goes in release order: before the first heading there that a
    release lists later, or at the section's end.
    """
    lines = changelog.split("\n")
    try:
        start = lines.index(UNRELEASED)
    except ValueError:
        sys.exit("changelog: CHANGELOG.md has no '## [Unreleased]' line")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")), len(lines))
    body = lines[start + 1:end]
    while body and not body[-1].strip():
        body.pop()

    order = [heading for heading in CATEGORIES.values() if heading]
    for heading, entries in new.items():
        title = f"### {heading}"
        if title in body:
            at = body.index(title)
            stop = next((i for i in range(at + 1, len(body)) if body[i].startswith("### ")), len(body))
            while stop > at + 1 and not body[stop - 1].strip():
                stop -= 1
            body[stop:stop] = [line for entry in entries for line in entry.split("\n")]
        else:
            block = [title, ""] + [line for entry in entries for line in entry.split("\n")]
            later = [f"### {h}" for h in order[order.index(heading) + 1:]]
            at = next((i for i, line in enumerate(body) if line in later), None)
            if at is None:
                body += [""] + block
            else:
                body[at:at] = block + [""]
    return "\n".join(lines[:start + 1] + body + [""] + lines[end:])


def cmd_assemble(args):
    found = problems()
    if found:
        for message in found:
            print(f"changelog: {message}", file=sys.stderr)
        sys.exit(1)
    new = sections()
    if not args.write:
        for heading, entries in new.items():
            print(f"### {heading}\n")
            print("\n".join(entries))
            print()
        return
    if new:
        CHANGELOG.write_text(merged(CHANGELOG.read_text(), new))
    removed = 0
    for _, path in fragments():
        if git("rm", "--quiet", "--", str(path.relative_to(ROOT))).returncode != 0:
            path.unlink()
        removed += 1
    print(f"changelog: moved {removed} fragment(s) into CHANGELOG.md [Unreleased]")


def cmd_count(_args):
    print(len([1 for category, _ in fragments() if CATEGORIES[category]]))


def cmd_new(args):
    if args.category not in CATEGORIES:
        sys.exit(f"changelog: category is one of {', '.join(CATEGORIES)}")
    name = args.name if args.name.endswith(".md") else f"{args.name}.md"
    if not NAME.match(name):
        sys.exit("changelog: name it `<issue>-<slug>` or `<slug>`, lower case, digits and dashes")
    path = FRAGMENTS / args.category / name
    if path.exists():
        sys.exit(f"changelog: {path.relative_to(ROOT)} exists")
    path.parent.mkdir(parents=True, exist_ok=True)
    if args.category == "internal":
        path.write_text("Why this source change has nothing to announce.\n")
    else:
        path.write_text("- **What changed, for the reader of the release notes.** Then the detail,\n  wrapped, continuation lines indented two spaces (#issue).\n")
    print(path.relative_to(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--base", help="base ref of the pull request, e.g. origin/master")
    check.set_defaults(run=cmd_check)
    assemble = sub.add_parser("assemble")
    assemble.add_argument("--write", action="store_true")
    assemble.set_defaults(run=cmd_assemble)
    sub.add_parser("count").set_defaults(run=cmd_count)
    new = sub.add_parser("new")
    new.add_argument("category")
    new.add_argument("name")
    new.set_defaults(run=cmd_new)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
