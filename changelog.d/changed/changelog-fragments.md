- **For contributors: the changelog is fragments, and a script lands pull
  requests.** A change adds one file under `changelog.d/<category>/` where
  it used to edit `CHANGELOG.md`, so open pull requests no longer conflict
  with each other; `scripts/changelog.py` creates, checks and assembles
  them, and CI requires one for a change to library or binary source.
  `scripts/land-pr.sh <n>` takes a pull request through rebase, CI, review
  and merge without attendance. Nothing in the library changes.
