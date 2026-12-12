# Changelog fragments

A change announces itself with one file here, not with an edit to
`CHANGELOG.md`. Two open pull requests then never touch the same lines, and
neither has to be rebased because the other merged.

```text
changelog.d/
  breaking/   ### Breaking Changes
  fixed/      ### Fixed
  added/      ### Added
  changed/    ### Changed
  docs/       ### Documentation
  internal/   not published: why a source change has nothing to announce
```

```bash
scripts/changelog.py new fixed 926-rule-delete   # creates fixed/926-rule-delete.md
```

A fragment is Markdown as it will appear in the release notes: one bullet (or
a few), the first line starting `- `, continuation lines indented two spaces,
no headings. Name it `<issue>-<slug>.md`; entries are listed in issue order.

A pull request that changes `crates/*/src/` or `bins/*/src/` must add a
fragment; the `audits` job checks (`scripts/changelog.py check --base …`). If
a user would notice nothing, say so in `internal/<slug>.md`: the reason is
reviewed, and the file is dropped at release.

`scripts/cut-release.sh` runs `scripts/changelog.py assemble --write`, which
moves every fragment under `## [Unreleased]` and deletes the files, then
promotes that section to the release.
