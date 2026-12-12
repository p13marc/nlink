- **For contributors: two CI gates on what the tests do not run.** Every
  test that skips in the privileged lane must be listed, with its reason,
  in `crates/nlink/tests/integration/CI_SKIPS.txt`
  (`scripts/integration_report.py`); the first list has 41. And a
  `pub async fn` that no integration test names must be in
  `scripts/audit-test-coverage.baseline`, which starts at 402 of 727 and
  only shrinks (`scripts/audit_test_coverage.py`).
