//! `known_bug!`: an assertion that is expected to fail, with the issue
//! that says why.
//!
//! A bug that is found gets its test before its fix. The test states what
//! should hold and runs up to the one assertion the bug breaks, and that
//! assertion is a `known_bug!`:
//!
//! ```text
//! let rules = ip_json(&ns, &["rule", "show"])?;                  // setup: fails as usual
//! known_bug!(926, has_priority(&rules, 0), "the local rule survives");
//! ```
//!
//! While the condition is false the marker prints a line and the test
//! passes. Once it is true the marker fails and says to make it an
//! `assert!`: the PR that fixes the bug does that, so master's CI showed
//! the test red (the marker passed on a false condition) and the PR's CI
//! shows it green. Only that one assertion is inverted. Everything around
//! it uses `?` and `assert!`, so a test that breaks for another reason
//! still fails. Never put a whole test body in the condition.
//!
//! `scripts/audit-known-bugs.sh` lists every marker.

/// What [`known_bug!`](crate::known_bug) does with its condition.
#[track_caller]
pub fn check(issue: u32, fixed: bool, what: &str) {
    assert!(
        !fixed,
        "known bug #{issue} no longer reproduces ({what}): change this `known_bug!` to `assert!` \
         in the PR that fixes #{issue}"
    );
    eprintln!("known bug #{issue} still present: {what}");
}

/// How a call ended, for a marker's message: `ok`, or the error as it prints.
pub fn said<T>(result: &nlink::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("error: {e}"),
    }
}

/// `known_bug!(issue, condition, "what should hold")`: `condition` is what
/// an `assert!` would take, and is false while issue `issue` is open.
#[macro_export]
macro_rules! known_bug {
    ($issue:literal, $fixed:expr, $($what:tt)+) => {
        $crate::common::known_bug::check($issue, $fixed, &format!($($what)+))
    };
}
