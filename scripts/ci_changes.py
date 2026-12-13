#!/usr/bin/env python3
"""Which CI jobs a change needs, from the files it touches.

    scripts/ci_changes.py --base origin/master     the jobs, as `job=true|false`
                                                   (stdout), and which file
                                                   asked for which (stderr)
    scripts/ci_changes.py --files a.rs b.md        classify a list (no git)
    scripts/ci_changes.py --self-test

Both workflows start with a `changes` job that runs this and exposes each
line as an output; every other job is skipped when its output is `false`,
and only then (a `changes` job that fails skips nothing).
A change to a script used to run clippy, both test jobs, MSRV, semver, the
big-endian check and the privileged suite: about 42 minutes of runner time
for nothing a compiler would see.

The rules err one way. A file no rule knows runs everything, and so does
anything that defines CI (the workflows, this script) or the build (a
manifest, the lockfile, the toolchain). Without `--base`, or when the diff
cannot be computed, everything runs: that is the scheduled and the manual
run. `audits` is not listed because it always runs.

What a rule may leave out is decided by what the job reads:

  semver, docs, big_endian   the nlink library only (`-p nlink`)
  integration                crates/nlink and crates/nlink-macros
  deny                       manifests, the lockfile, deny.toml
  doctest                    the Markdown that src/recipe_doctests.rs
                             compiles (read from that file, so a new recipe
                             is covered when it is registered)

`semver` is also left out, whatever the change, once the workspace version
is a breaking bump over the last release (the first `## [X.Y.Z]` in
CHANGELOG.md): cargo-semver-checks infers the release type from the two
versions, so for the rest of the cycle it allows every change and can only
pass. It was seven minutes of runner time on every pull request for that.
It runs between a release and the cycle's first breaking bump, where an
accidental break is what it catches; `publish-crates.yml` gates the release
itself.
"""
import argparse
import fnmatch
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
JOBS = [
    "clippy", "test", "test_all_features", "doctest", "msrv", "docs",
    "deny", "semver", "big_endian", "integration",
]
ALL = frozenset(JOBS)
NONE = frozenset()
# Everything that compiles the workspace's own targets.
BUILD = frozenset({"clippy", "test", "test_all_features", "doctest", "msrv"})

# First match wins. A pattern's `*` does not cross a `/`; `**` does.
RULES = [
    # CI itself, and what every build reads.
    (".forgejo/**", ALL),
    ("scripts/ci_changes.py", ALL),
    ("Cargo.toml", ALL),
    ("Cargo.lock", ALL),
    ("**/Cargo.toml", ALL),
    ("rust-toolchain.toml", ALL),
    (".cargo/**", ALL),
    ("deny.toml", frozenset({"deny"})),
    # The library and its macros: everything.
    ("crates/*/src/**", ALL),
    ("crates/*/build.rs", ALL),
    # The library's tests and examples: every build, and the privileged
    # suite. Not its public API, its rustdoc or its big-endian check.
    ("crates/*/tests/**", BUILD | {"integration"}),
    ("crates/*/examples/**", BUILD | {"integration"}),
    ("crates/*/benches/**", BUILD),
    # The demo binaries: nothing that reads `-p nlink` alone.
    ("bins/**", BUILD),
    # The privileged lane's own report, and how it runs the suite.
    ("scripts/integration_report.py", frozenset({"integration"})),
    (".config/nextest.toml", frozenset({"integration"})),
    # The other scripts and the audits' data: the audits job, which always
    # runs.
    ("scripts/**", NONE),
    ("third_party/**", NONE),
    # Prose. The Markdown that is compiled is matched before this, in
    # `jobs_for`.
    ("**/*.md", NONE),
    ("docs/**", NONE),
    ("changelog.d/**", NONE),
    ("LICENSE*", NONE),
    (".gitignore", NONE),
    (".gitattributes", NONE),
    ("renovate.json", NONE),
]


def matches(path, pattern):
    """`*` stays inside one path component; `**` spans them."""
    regex = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            regex += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            regex += ".*"
            i += 2
        elif pattern[i] == "*":
            regex += "[^/]*"
            i += 1
        else:
            regex += re.escape(pattern[i])
            i += 1
    return re.fullmatch(regex, path) is not None


DOCTESTS = "crates/nlink/src/recipe_doctests.rs"


def compiled_docs():
    """Markdown that source includes: path -> the jobs that read it.

    What recipe_doctests.rs includes is compiled as doctests and nothing
    else (the module is `cfg(doctest)`). Markdown any other source file
    includes is part of the crate, so it runs everything. None when the
    doctest file is gone: then no Markdown is known to be prose.
    """
    if not (ROOT / DOCTESTS).exists():
        return None
    found = {}
    for source in sorted(ROOT.glob("crates/*/src/**/*.rs")) + sorted(ROOT.glob("bins/*/src/**/*.rs")):
        for include in re.findall(r'include_str!\(\s*"([^"]+\.md)"\s*\)', source.read_text()):
            try:
                path = (source.parent / include).resolve().relative_to(ROOT).as_posix()
            except ValueError:
                continue
            if source.relative_to(ROOT).as_posix() == DOCTESTS:
                found.setdefault(path, frozenset({"doctest"}))
            else:
                found[path] = ALL
    return found


def jobs_for(path, docs):
    """(jobs, the rule that decided) for one changed file."""
    if docs is None and path.endswith(".md"):
        return ALL, "recipe_doctests.rs is missing"
    if docs and path in docs:
        return docs[path], "included by source"
    for pattern, jobs in RULES:
        if matches(path, pattern):
            return jobs, pattern
    return ALL, "no rule: everything"


def classify(paths, docs):
    needed, why = set(), []
    for path in paths:
        jobs, rule = jobs_for(path, docs)
        needed |= jobs
        why.append((path, rule, jobs))
    return needed, why


def changed(base):
    """The files the commits since the merge base touch, or None."""
    def git(*args):
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)

    if git("rev-parse", "--verify", "--quiet", base).returncode != 0:
        remote, _, branch = base.partition("/")
        git("fetch", "--quiet", remote, f"+refs/heads/{branch}:refs/remotes/{remote}/{branch}")
    diff = git("diff", "--name-only", "--no-renames", f"{base}...HEAD")
    if diff.returncode != 0:
        print(f"ci_changes: cannot diff against {base}: {diff.stderr.strip()}", file=sys.stderr)
        return None
    return [line for line in diff.stdout.splitlines() if line]


SELF_TEST = [
    # (files, the jobs that must run; audits always does)
    (["CLAUDE.md"], NONE),
    (["CHANGELOG.md", "changelog.d/fixed/1-x.md", "docs/migration_guide/a.md"], NONE),
    (["scripts/land-pr.sh", "scripts/audit-uapi-constants.map"], NONE),
    (["third_party/ynl-specs/ovpn.yaml"], NONE),
    ([".gitattributes"], NONE),
    (["scripts/integration_report.py"], {"integration"}),
    ([".config/nextest.toml"], {"integration"}),
    (["docs/recipes/bridge-vlan.md"], {"doctest"}),
    (["README.md"], {"doctest"}),
    (["docs/recipes/README.md"], NONE),
    # Markdown a source file other than recipe_doctests.rs includes.
    (["docs/intro.md"], ALL),
    (["deny.toml"], {"deny"}),
    (["bins/tc/src/main.rs"], BUILD),
    (["bins/ip/tests/cli_parsing.rs"], BUILD),
    (["crates/nlink/tests/integration/tc.rs"], BUILD | {"integration"}),
    (["crates/nlink/tests/integration/CI_SKIPS.txt"], BUILD | {"integration"}),
    (["crates/nlink/examples/route/add.rs"], BUILD | {"integration"}),
    (["crates/nlink/src/netlink/tc.rs"], ALL),
    (["crates/nlink-macros/src/lib.rs"], ALL),
    (["crates/nlink/Cargo.toml"], ALL),
    (["Cargo.lock"], ALL),
    (["rust-toolchain.toml"], ALL),
    ([".forgejo/workflows/ci.yml"], ALL),
    (["scripts/ci_changes.py"], ALL),
    (["some/new/thing.bin"], ALL),
    (["Makefile"], ALL),
    # A union: the widest file decides.
    (["CLAUDE.md", "bins/tc/src/main.rs", "deny.toml"], BUILD | {"deny"}),
    (["docs/recipes/bridge-vlan.md", "crates/nlink/src/lib.rs"], ALL),
    ([], NONE),
]


def workspace_version():
    """`version` in the root Cargo.toml's `[workspace.package]`."""
    text = (ROOT / "Cargo.toml").read_text()
    section = re.search(r"^\[workspace\.package\]$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    found = section and re.search(r'^version\s*=\s*"([^"]+)"', section.group(1), re.M)
    return found.group(1) if found else None


def released_version():
    """The last release: CHANGELOG.md's first `## [X.Y.Z]` heading."""
    try:
        text = (ROOT / "CHANGELOG.md").read_text()
    except OSError:
        return None
    found = re.search(r"^## \[(\d+\.\d+\.\d+)\]", text, re.M)
    return found.group(1) if found else None


def breaking_bump(version, released):
    """Is `version` a breaking release after `released`, by Cargo's rules
    (for 0.y.z the y is the major)? Then cargo-semver-checks allows every
    change. Anything unreadable is not."""
    def parts(v):
        found = v and re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", v)
        return tuple(int(x) for x in found.groups()) if found else None
    new, old = parts(version), parts(released)
    if not new or not old or new <= old:
        return False
    return new[0] > old[0] or (new[0] == 0 and new[1] > old[1])


def self_test():
    doctest = frozenset({"doctest"})
    docs = {"README.md": doctest, "docs/recipes/bridge-vlan.md": doctest, "docs/intro.md": ALL}
    failed = 0
    for files, expected in SELF_TEST:
        got, _ = classify(files, docs)
        if got != set(expected):
            failed += 1
            print(f"FAIL {files}: got {sorted(got)}, expected {sorted(expected)}")
    # The real list comes from the real file.
    real = compiled_docs()
    if not real or real.get("README.md") != doctest or not any(d.startswith("docs/recipes/") for d in real):
        failed += 1
        print(f"FAIL compiled_docs(): {real}")
    # semver is settled by a breaking bump, and only by one.
    for version, released, expected in [
        ("0.34.0", "0.33.0", True), ("0.33.1", "0.33.0", False), ("0.33.0", "0.33.0", False),
        ("1.0.0", "0.33.0", True), ("1.2.0", "1.1.0", False), ("2.0.0", "1.1.0", True),
        ("0.32.0", "0.33.0", False), ("0.34.0-rc.1", "0.33.0", True), (None, "0.33.0", False),
        ("0.34.0", None, False),
    ]:
        if breaking_bump(version, released) != expected:
            failed += 1
            print(f"FAIL breaking_bump({version}, {released}) is not {expected}")
    if not workspace_version() or not released_version():
        failed += 1
        print(f"FAIL: workspace {workspace_version()}, released {released_version()}")
    # With no list of compiled docs, Markdown is not assumed to be prose.
    if classify(["docs/recipes/x.md"], None)[0] != set(ALL):
        failed += 1
        print("FAIL: Markdown with no recipe_doctests.rs must run everything")
    # A job gated on an output nobody sets never runs: `'' == 'true'` is
    # false. Every output a workflow reads must be one this script prints
    # and one that workflow's `changes` job declares.
    workflows = sorted((ROOT / ".forgejo/workflows").glob("*.yml"))
    gated = 0
    for workflow in workflows:
        text = workflow.read_text()
        used = set(re.findall(r"needs\.changes\.outputs\.([A-Za-z_]+)", text))
        declared = set(re.findall(r"^      ([a-z_]+): \$\{\{ steps\.classify\.outputs\.([a-z_]+) \}\}", text, re.M))
        for name in sorted(used):
            gated += 1
            if name not in JOBS:
                failed += 1
                print(f"FAIL {workflow.name}: reads output `{name}`, which this script does not print")
            if (name, name) not in declared:
                failed += 1
                print(f"FAIL {workflow.name}: reads output `{name}`, which its `changes` job does not declare")
        for name, source in sorted(declared):
            if name != source or name not in JOBS:
                failed += 1
                print(f"FAIL {workflow.name}: `changes` declares `{name}` from `{source}`")
    # A script a gated job runs must send its changes to that job. The
    # generic `scripts/**` rule is for what only `audits` runs.
    for workflow in workflows:
        job = None
        for line in workflow.read_text().splitlines():
            head = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if head:
                job = head.group(1)
            if job in (None, "audits", "changes") or line.lstrip().startswith("#"):
                continue
            for script in re.findall(r"\bscripts/[A-Za-z0-9_./-]+", line):
                jobs, rule = jobs_for(script, {})
                if rule == "scripts/**":
                    failed += 1
                    print(f"FAIL {workflow.name}: job `{job}` runs {script}, which has no rule of its own")
    # A job is skipped only on an explicit `false`: a gate written
    # `== 'true'` skips, green, when the `changes` job fails.
    for workflow in workflows:
        for number, line in enumerate(workflow.read_text().splitlines(), 1):
            if line.lstrip().startswith("#") or "needs.changes.outputs." not in line:
                continue
            if "== 'true'" in line or "!= 'false'" not in line:
                failed += 1
                print(f"FAIL {workflow.name}:{number}: gate on `!= 'false'`, not `== 'true'`")
            if line.startswith("    if:") and "always()" not in line:
                failed += 1
                print(f"FAIL {workflow.name}:{number}: a job's gate needs `always() &&`, or a failed `changes` skips it")
    read = set()
    for workflow in workflows:
        read |= set(re.findall(r"needs\.changes\.outputs\.([A-Za-z_]+)", workflow.read_text()))
    for job in JOBS:
        if job not in read:
            failed += 1
            print(f"FAIL: no workflow reads output `{job}`")
    if failed:
        sys.exit(f"ci_changes self-test: {failed} failed")
    print(f"ci_changes self-test: {len(SELF_TEST) + 4} checks passed; {gated} gated outputs in {len(workflows)} workflows agree")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", help="the pull request's base, e.g. origin/master")
    parser.add_argument("--files", nargs="*", help="classify these paths instead of a diff")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return

    if args.files is not None:
        paths = args.files
    elif args.base:
        paths = changed(args.base)
    else:
        paths = None

    if paths is None:
        needed, why = set(ALL), []
        print("ci_changes: no base to compare with: every job runs", file=sys.stderr)
    else:
        needed, why = classify(paths, compiled_docs())
    version, released = workspace_version(), released_version()
    if "semver" in needed and breaking_bump(version, released):
        needed.discard("semver")
        print(f"ci_changes: semver: {version} is a breaking release after {released}, "
              "so every change passes it; skipped", file=sys.stderr)
    if paths is not None:
        for path, rule, jobs in why:
            label = "everything" if jobs == ALL else (", ".join(j for j in JOBS if j in jobs) or "audits only")
            print(f"  {path}  [{rule}]  ->  {label}", file=sys.stderr)
        skipped = [job for job in JOBS if job not in needed]
        print(f"ci_changes: runs {len(needed)} of {len(JOBS)} jobs; skips: {', '.join(skipped) or 'none'}", file=sys.stderr)
    for job in JOBS:
        print(f"{job}={'true' if job in needed else 'false'}")


if __name__ == "__main__":
    main()
