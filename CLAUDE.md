# CLAUDE.md

Guidance for Claude Code working on this repository. Conventions
and invariants only — for API tutorials, follow the pointers to
source doc-strings, `docs/recipes/`, and `crates/nlink/examples/`.

## Project Overview

`nlink` is a Rust library for Linux network configuration via
netlink. The library is the deliverable; the `bins/{ip,tc,ss,nft,
wifi,devlink}` binaries exist as proof-of-concept demonstrations.
Every produced binary is `nlink-` prefixed (`nlink-ip`, `nlink-tc`,
…) so it never shadows the real system tool — the `[[bin]] name` in
each `bins/*/Cargo.toml` matches the package name. CLI integration
tests reference binaries via `env!("CARGO_BIN_EXE_nlink-<tool>")`.

Key design invariants:
- **Custom netlink** — no `rtnetlink` / `netlink-packet-*`
  dependency. We own the wire format end-to-end.
- **Async/tokio native** via `AsyncFd`.
- **Library-first**: binaries are thin wrappers over typed APIs.
- **Single publishable crate** (`nlink`) with feature flags. All
  binaries are `publish = false`.
- Rust edition 2024.

## Build & Test

```bash
cargo build                               # all crates + bins
cargo build -p nlink                      # library only
cargo test -p nlink --lib                 # library unit tests

# Lint and dep hygiene before any commit
cargo clippy --workspace --all-targets --all-features -- --deny warnings
cargo clippy -p nlink --all-targets -- --deny warnings   # no features: what a dependent builds (#916)
cargo machete                             # no unused deps
```

MSRV is 1.88 (`rust-version` in the workspace `Cargo.toml`; CI's `msrv`
job checks it): the oldest stable that builds every target with every
feature, as checked with `cargo +1.88.0 check --workspace --all-targets
--all-features` (#532). Before using a newer language or std feature, check
it there; raise the MSRV only in a minor release, and say so in the
CHANGELOG.

## Landing a change

**The changelog is fragments.** A change announces itself with one file
under `changelog.d/<category>/` (`breaking`, `fixed`, `added`, `changed`,
`docs`), not with an edit to `CHANGELOG.md`:

```bash
scripts/changelog.py new fixed 926-rule-delete    # then write the bullet
```

Every pull request used to edit the top of `CHANGELOG.md`, so each merge
conflicted with every other open pull request, and since a branch must be
up to date to merge, each conflict cost a rebase and a CI run. A pull
request that changes `crates/*/src/` or `bins/*/src/` owes a fragment (the
`audits` job runs `scripts/changelog.py check --base`); when a user would
notice nothing, `changelog.d/internal/<slug>.md` says why, and is dropped at
release. `scripts/cut-release.sh` folds the fragments into `[Unreleased]`
before it promotes it. `changelog.d/README.md` has the format.

**A change a caller can see also gets its lines in the cycle's migration
guide** (`docs/migration_guide/<from>-to-<to>.md`): a `###` entry under
"Compile breaks" for a signature change, a bullet under the area's
subsection of "Behaviour changes" otherwise. The guides merge with git's
union driver (`.gitattributes`), so two pull requests that add sections do
not conflict on a rebase. Seven batches each needed that conflict resolved
by hand before it was set (#1019). The driver never reports a conflict: a
pull request that rewords or removes lines of a guide, where master changed
the same or neighbouring lines, ends up with both versions, and a line it
removed can come back. Read the guide after that rebase;
`scripts/land-pr.sh` will not stop for it.

**`scripts/land-pr.sh <n>` lands a pull request unattended.** Run it in the
branch's checkout. It rebases when the branch is behind, waits for CI and
for the review, goes round again if master moved meanwhile, merges with a
merge commit, and checks master has the commit. It stops without merging on
red CI, a blocking review or a rebase conflict. Forgejo has no merge queue;
run it for one pull request after another.

**CI runs the jobs a change needs.** Both workflows start with a `changes`
job: `scripts/ci_changes.py` maps the files a pull request touches to the
jobs that read them, and every other job but `audits` has an `if:` on its
own output. A change to a script or to prose runs `audits` alone; one under
`bins/` skips the privileged suite, semver, rustdoc and the big-endian
check; a recipe (any Markdown `src/recipe_doctests.rs` compiles) runs the
doctests, which a path filter on the trigger used to skip altogether.
Library source, a manifest, the lockfile, a workflow, or a file with no
rule runs everything. A skipped job reports success, so nothing downstream
changes; that is also why each gate reads `always() && … != 'false'`: a
job is skipped only when `changes` said so, never because it failed. `python3 scripts/ci_changes.py --base origin/master`
says what a branch will run; a new job gets a line in the script's `JOBS`,
an output in `changes`, and its `if:`. The filter does not pick tests
inside a job: one crate with a shared core has no safe file-to-test map.
`semver` is also skipped for the rest of a cycle once its first breaking
pull request bumps the workspace version: cargo-semver-checks then allows
every change, and `publish-crates.yml` still gates the release. `cargo
machete` is a step of `audits`, not a job.

**Batch by area.** One pull request per issue costs one CI run and one
review each, in series. Fixes in one area go in one pull request, one commit
per issue, each commit and the description carrying its own `Closes #N`
line.

## Integration tests

Live under `crates/nlink/tests/integration/` and require root +
network namespaces. Maintainer runs `cargo test` as a regular
user, so root-gated tests would **bit-rot silently** if they
weren't both (a) gated with `nlink::require_root!()` (so they
skip cleanly as non-root) and (b) run under the privileged-CI
gate that landed in 0.15.0 (Plan 140 — see
`.forgejo/workflows/integration.yml`; runs on every PR to master,
and no longer again after the merge since 2026-11-21). That job gates as of #350; before it, `continue-on-error:
true` was swallowing a suite failing 278 of its 361 tests, because
the runner's container lacked `apparmor=unconfined` (so the nsfs
bind mount every `LabNamespace` does was denied) and did not mount
`/lib/modules` (so every built-in module read as absent and its
tests skipped). The container's full contract — those two plus
`CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `seccomp=unconfined` — is stated
in the workflow and enforced on the runner, not requestable from
the workflow. For local validation as a non-root user, the
`--apply` example runners stay the canonical channel (e.g.,
`examples/netfilter/conntrack.rs --apply`).

```bash
# The CI lane's features; the runner puts sudo in front of the test binary only.
# As CI runs it: cargo-nextest, one process per test, four at a time.
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='sudo -E' \
  cargo nextest run -p nlink --test integration --profile ci \
  --features lab,sockdiag,namespace_watcher,process,serde,replay,tuntap

# Without nextest: one process, so one thread.
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='sudo -E' \
  cargo test -p nlink --test integration --features lab,sockdiag,namespace_watcher,process,serde,replay,tuntap \
  -- --test-threads=1
```

**The suite runs under cargo-nextest** (`.config/nextest.toml`). Each test
is its own process, which is what lets them run in parallel: as threads of
one `cargo test` process they had to be `--test-threads=1`. 876 tests took
175 s that way and take about 40 s on six CPUs, 54 s on two. It also
reports every failure where `cargo test` stopped at the first failing
binary, and kills and names a test that hangs. There are **no retries**: a
test that fails one run in three has been a race in the library every time
(#771, #797, #870, #1023). A test must not depend on another test's
process, or on being alone on the host: no shared statics, no fixed
namespace or file name (`TestNamespace::new`, the tests' name for
`LabNamespace`, adds the pid and a counter), and a test that watches
`/run/netns` or lists namespaces looks for its own names and lets the
rest pass, as `namespace_watcher.rs` does.

For new tests that need root, gate with `nlink::require_root!()`
(early-returns `Ok(())` when `euid != 0`). For the few operations the
kernel checks against `init_user_ns` no matter what the container was
granted — mounting over `/etc` or remounting `/sys` in a spawned
namespace, the TC police rate table, creating a WireGuard device,
`NETLINK_LISTEN_ALL_NSID` (`CAP_NET_BROADCAST`), loading a BPF program
(`CAP_BPF`) — add
`nlink::require_host_root!()`: `euid == 0` is also true inside a
rootless container, which is where six tests were failing instead of
skipping (#357). An environment that really is host root sets
`NLINK_TEST_STRICT_HOST_ROOT=1` so those skips become failures; the
privileged lane is rootless and does not. For tests that depend
on a specific kernel module, also gate with
`nlink::require_module!("nf_conntrack")`. `has_module()` asks three
questions — `/sys/module/<name>`, `modules.builtin`, `modules.dep` —
because the first alone answers "no" for most of what the kernel can
provide: sysfs publishes a directory for a built-in only if it exports
parameters, and for a loadable module only once it is loaded. It used
to check `/sys/module` alone, documented as covering built-ins, and
**it does not**; every miss became a skip, and a skipped test reports
`ok`. That is how a dozen TC bugs sat behind a green suite for a
release cycle (#273).

**A silent skip is indistinguishable from a pass.** Set
`NLINK_TEST_STRICT_MODULES` to a comma-separated list of modules the
environment is expected to provide and a skip for any of them fails
instead; the privileged CI workflow sets it to the same list its guard
step verifies. A list, not a flag — failing on genuinely optional
features (`ovpn` needs 6.16) would just teach everyone to ignore the
job.

**Every skip in the privileged lane is on record.** The lane's log goes
through `scripts/integration_report.py`, which holds each `Skipping test:`
line to `crates/nlink/tests/integration/CI_SKIPS.txt`. A test that skips
and is not listed fails the job, and so does a listed test that ran. A new
test that cannot run there (it needs host root, or a module the runner's
kernel lacks) adds its line, `<test><TAB><message>`, in the same pull
request; `--print-ledger` prints the lines a log needs. The report also
lists the `known_bug!` markers still present. The `host root` lines are
run by `scripts/host-root-tests.sh`, as host root with
`NLINK_TEST_STRICT_HOST_ROOT=1`, and `cut-release.sh` runs it before every
cut (#1022); run it too before landing a change those tests cover.

**Simulated hardware runs in a VM.** `mac80211_hwsim` and `netdevsim` are
in neither the runner's kernel nor a cloud kernel, so the tests that need
them (`genl_sim.rs`: nl80211, hwsim, devlink) skip in CI.
`scripts/sim-lane.sh` builds a 6.12 kernel with both in podman, and runs
them in a qemu VM as root, where those skips fail. Run it after a change to
those families: #977 and #979 were fixed against the wire format alone, and
waited for this to be tested live.

**A public async fn has an integration test.**
`scripts/audit_test_coverage.py` (in the `audits` job) fails on a
`pub async fn` in `crates/nlink/src` that no file under
`crates/nlink/tests/` names. The 2026-12 review found 65 bugs, most in
methods no test called. What had no test when the gate landed (402 of
727 functions) is listed in
`scripts/audit-test-coverage.baseline`, which only shrinks: a line that is
covered now also fails, until `--prune` removes it. New code gets its test;
only what needs hardware is added there, with a `# reason`. `--report`
prints the untested functions by file.

For new examples, prefer the `--apply` runner pattern over assertions.

### Test helpers and the red→green rule

Shared helpers live in `crates/nlink/tests/common/` (test-only, not
`nlink::lab`), and `tests/integration/harness.rs` checks each one where
it must fail:

- `traffic` — `in_ns`, `lo_up`, `send_udp`, `send_tcp_syns`,
  `deliver_udp` (counts what arrives in the other namespace), `ping`;
- `counters` — `rule_packets`, `class_stats`;
- `topo::NsPair` — two namespaces, a veth, both families, operstate UP;
- `converge` — `case(..).purging().check(..)` + `assert_converges` for
  tables of declarative cases, and `assert_transition` for "apply A, then
  B": every step applies, diffs empty, applies with no changes, diffs
  empty. Implemented for `NetworkConfig`, `NftablesConfig`,
  `WireguardConfig`; `ip_json` reads the kernel through something other
  than nlink;
- `events::expect_event{,_without}` — an expected event that does not
  arrive is a failure;
- `known_bug!(N, condition, "what should hold")` — an assertion expected
  to fail while issue #N is open. It prints `known bug #N still present`
  and the test passes; once the condition holds it fails and says to make
  it an `assert!`. It inverts that one assertion only: the setup around
  it keeps its `?` and `assert!`, so a test that breaks for another
  reason still fails. `scripts/audit-known-bugs.sh` lists every marker.

The 0.31 audit filed 53 bugs that a suite of ~2400 tests missed, nearly
all in shapes no test exercised: a declared value changed **A→B** in place
(the echo tests only re-applied), a removal of something still
**referenced**, traffic through **ingress/forwarding**, an event that
**never came** (`events.rs` accepted that "due to timing"). So **a bug
that is found gets its test first**, in the shape that missed it, stating
what should hold and marked `known_bug!` (`tests/integration/regress_*.rs`
hold the 2026-12-12 review's). The PR that fixes the bug turns the marker
into `assert!`: master's CI was the red run, and the PR's is the green
one. A fix for a bug with no marker still lands with a test that **fails
without the fix** — run it against the unfixed code first and say so in
the PR. A test that needs a module outside the CI strict list adds it
to both the guard step and `NLINK_TEST_STRICT_MODULES` in
`.forgejo/workflows/integration.yml`, or it skips there and reports `ok`.

## Architecture

| Layer | Path | Role |
|---|---|---|
| Library | `crates/nlink/` | Single publishable crate with feature flags |
| Binaries | `bins/{ip,tc,ss,nft,wifi,devlink}` | CLI demos consuming the library |
| Recipes | `docs/recipes/` | End-to-end markdown walkthroughs |
| Examples | `crates/nlink/examples/` | Runnable demos per subsystem |
| Plans | Forge issues + `changelog.d/` | In-flight work + roadmap (a per-cycle `plans/` dir is recreated when a cycle opens and deleted at cut) |

Inside `crates/nlink/src/`:
- `netlink/` — the core protocol stack (always built). Submodules
  per RTNetlink concept (`tc.rs`, `filter.rs`, `action.rs`,
  `link.rs`, `route.rs`, `rule.rs`, `nexthop.rs`, `mpls.rs`,
  `srv6.rs`, `bridge_vlan.rs`, `fdb.rs`, …) and per non-RTNetlink
  protocol (`netfilter.rs`, `xfrm.rs`, `connector.rs`,
  `uevent.rs`, `audit.rs`, `selinux.rs`, `fib_lookup.rs`,
  `nftables/`, `genl/`).
- `netlink/genl/{wireguard,macsec,mptcp,ethtool,nl80211,devlink,dpll,net_shaper,ovpn,hwsim}/`
  — Generic Netlink families. `hwsim` (`MAC80211_HWSIM` radios) is
  unverified on a live kernel.
- `netlink/namespace/` — `Netns` (owned handle), `NetnsRef` (a
  serializable description), `NetnsTarget` (what every `*_in` takes) and
  `NetnsCommand` (0.32, #520/#521/#532).
- `netlink/nflog.rs` — `Connection<Nflog>`, reading what an NFLOG group
  sends (0.32, #528).
- `blocking.rs` — `nlink::blocking::Connection<P>`: a worker thread with a
  current-thread runtime, safe to call from a `Drop` inside tokio (0.32,
  #533).
- `netlink/config/` — declarative `NetworkConfig` (diff + apply +
  reconcile + opt-in purge).
- `netlink/{resync,resync_ext,reflector}.rs` — ENOBUFS-resync event
  streams, the `ResyncStreamExt` combinators, and the kube-rs-style
  `Store<K,V>` watch-cache (`ReflectExt::reflect`).
- `netlink/{ratelimit,impair,diagnostics}.rs` — high-level helpers.
  Both `RateLimiter` and `PerHostLimiter` expose the idempotent
  `reconcile{,_dry_run,_with_options}` trio alongside the
  destructive `apply` (0.24, #169).
- `sockdiag/` — high-level socket-diagnostics API (feature
  `sockdiag`; the wire layer is `netlink/sockdiag.rs`): typed
  queries + `FilterExpr` (ss grammar) with a full
  `INET_DIAG_REQ_BYTECODE` compiler (`bytecode.rs` —
  `compile_filter` lowers ports/addresses/or/not kernel-side and
  hoists `state` into `idiag_states`; client-side backstop applies
  automatically when inexact), socket→process/cgroup attribution
  (`procmap.rs` — `/proc` reads are fine here, the sysfs audit gate
  only covers `netlink/`), cookie-keyed TCP goodput deltas
  (`rate.rs` — TCP-only; UDP diag has no byte counters), and typed
  CC internals (`CcInfo`: BBR/DCTCP/vegas). All 0.24, #162/#163/#171.
- `lab/` — namespace + integration-test harness (feature `lab`).

Types are zero-copy via the `zerocopy` crate (`#[repr(C)]` +
`FromBytes` + `IntoBytes` + `Immutable` + `KnownLayout`). No
unsafe pointer casts in `types/`.

### Feature flags

| Feature | Purpose |
|---|---|
| `sockdiag` | Socket diagnostics (`NETLINK_SOCK_DIAG`) |
| `tuntap` | TUN/TAP device management; `TunTap::into_async()` gives an `AsyncTunTap` (`recv`/`send`, `AsyncRead`/`AsyncWrite`; 0.34, #999). In the integration lane's features. |
| `output` | JSON/text output formatting helpers |
| `namespace_watcher` | Inotify-based netns watching |
| `lab` | `nlink::lab` namespace + integration-test harness |
| `syscall_batch` | `recvmmsg`/`sendmmsg` batching wired into eager + streaming dump paths (0.16+; opt-in for one soak release). Every slot holds a whole datagram, up to 1 MiB (#945): 32 MiB of address space per batched receive in flight, from a shared pool that keeps two idle |
| `serde` | `Serialize` + validating `Deserialize` on the declarative config types (`NetworkConfig` round-trips through JSON/YAML; addresses/routes as CIDR strings, MACs as `aa:bb:..`, validated via `try_from`). Also gates `ConfigDiff`/`NftablesDiff`/result-type `Serialize`. Pulls `serde_json` for the `NetworkConfig::{from_json_str,to_json_string}` helpers. |
| `schemars` | JSON Schema (draft 7) for `NetworkConfig` via `json_schema()` / `json_schema_value()` — wire into editor `json.schemas`/`yaml.schemas` or CI validation. Opt-in; implies `serde`; faithful to the human-facing JSON shape (CIDR strings, not parsed structs). 0.23+. |
| `process` | `NetnsCommand::{spawn_tokio, output_async}`: a namespace process as a tokio child (`tokio/process`). In the integration lane's features. 0.32+, #521. |
| `wireguard-keys` | `genl::wireguard::PrivateKey::{generate, public_key}` — X25519 key pairs without a crypto crate of your own (`x25519-dalek`). The key type itself, base64 and clamping, is always available. 0.31+, #529. |
| `replay` | `nlink::replay`: record a connection's traffic against a real kernel, replay it without one (`Recorder`, `Fixture`) — for testing code that drives nlink. Not in `full`: it hooks every socket. 0.32+, #168. |
| `full` | All of the above except `lab`, which is test code, and `replay`: enable them in dev-dependencies (0.32, #532) |

## Type-safe units (Rate / Bytes / Percent)

The TC API takes typed-unit newtypes at every boundary. This
permanently kills the unit-confusion bug class — there's no way
to silently mistake bits-per-second for bytes-per-second.

```rust
use nlink::{Rate, Bytes, Percent};

let r = Rate::mbit(100);              // Rate::{mbit,gbit,kbit,bytes_per_sec,bits_per_sec}
let r: Rate = "100mbit".parse()?;     // tc-style string round-trips with Display
assert_eq!(Rate::mbit(100).to_string(), "100mbit");

let b = Bytes::kib(32);               // binary KiB; also kb (decimal), mb, mib, gb, gib
let p = Percent::new(1.5);            // clamped 0..=100; from_fraction(0.015) too

// Saturating arithmetic
Rate::mbit(8) * Duration::from_secs(1) == Bytes::mb(1);
Bytes::mb(1) / Duration::from_secs(1) == Rate::mbit(8);
```

Internal storage is bytes/sec (matches kernel's `tc_ratespec.rate`).
Earlier nlink had a long-standing bug where
`HtbClassConfig::new("100mbit")` shaped at 800 Mbps because
bits-per-second got silently treated as bytes-per-second. With
`Rate`, that mistake is a compile error.

## Type-safe TC handles (TcHandle / FilterPriority)

TC connection methods take typed handles, never `&str` / `u32`.

```rust
use nlink::TcHandle;

let h = TcHandle::new(1, 0x10);             // 1:10
let h = TcHandle::ROOT;                     // root qdisc; also INGRESS, CLSACT
let h: TcHandle = "1:a".parse()?;           // tc(8) notation round-trip
TcHandle::ROOT.is_root();                   // inspection helpers

// Connection methods take TcHandle (not &str)
conn.add_qdisc_full("eth0", TcHandle::ROOT, Some(TcHandle::major_only(1)), htb).await?;
conn.add_class("eth0", TcHandle::major_only(1), TcHandle::new(1, 1), cfg).await?;

// TcMessage::handle() / TcMessage::parent() return TcHandle
for q in &qdiscs {
    if q.parent().is_root() { /* … */ }
}
```

`FilterPriority` is a `u16` with documented bands (operator 1..=49,
recipe 100..=199, app 200..=999, system 1000..). `PerPeerImpairer`
(`100 + i`) and `PerHostLimiter` (four per rule from `100 + 4i`, #434)
start in the recipe band so they don't fight operator-installed rules;
past 100 (resp. 25) rules they continue above 199, which is why each
tells its own filters by the class they target, not by the band (#491).

## TC API conventions

Every TC entity (qdisc, class, filter, action) follows one
shape. New TC code MUST match it; reviews bounce on drift.

### Typed config + fluent builder

```rust
use nlink::netlink::tc::HtbQdiscConfig;

let cfg = HtbQdiscConfig::new()
    .default_class(0x10)
    .r2q(10)
    .build();
```

- `pub fn new() -> Self`; fluent setters consume `self` and
  return `Self`; `pub fn build(self) -> Self` is a terminal
  no-op for symmetry (the kernel is the validator).
- Implements the relevant `QdiscConfig` / `FilterConfig` /
  `ActionConfig` trait — that's what `Connection<Route>` generic
  methods take.
- Public enums (mode/key kinds) carry `#[non_exhaustive]`.
  Public structs don't — fluent setters are the
  forward-compatible addition point.

### `parse_params` contract

```rust
impl FooConfig {
    pub fn parse_params(params: &[&str]) -> Result<Self> { ... }
}
```

- **Strict**: unknown tokens, missing values, and unparseable
  inner values all return
  `Error::invalid_message(format!("kind: ..."))`. **Silent
  skipping is a bug** — the typed parsers exist precisely
  because the old string-args builders swallowed unknown tokens.
- **Error shape**: every message starts with the kind name
  (`"htb: invalid r2q `foo` (expected unsigned integer)"`).
- **Token ordering**: any-order keyword. Positional optional
  args (`delay <time> [<jitter> [<corr>]]`) consume greedily
  up to the next keyword via a per-config `is_keyword` helper.
- **Aliases**: handle `tc(8)` synonyms (`classid`/`flowid`,
  `burst`/`buffer`/`maxburst`) in the same arm.
- **"Not modelled yet"**: when the kernel accepts a token the
  typed config doesn't carry, return a clear "not modelled by
  FooConfig" error pointing at the typed builder method.
  **Never silently fall back.**
- **Errors are stringly typed by design** — no typed parse-error
  variant. Format-string messages have proven readable across
  the 69 shipped parsers (35 qdisc + 4 class + 11 filter + 19 action).

The sealed `nlink::ParseParams` trait formalizes the inherent
method for generic dispatch (`fn run<C: ParseParams>(p: &[&str])
-> Result<C>`). One impl per shipped typed config, each forwarding
to its inherent `parse_params`; the inherent method stays so
existing direct callers don't break. The bin's `dispatch!` macros
bind through the trait so the contract is type-checked, not just
convention.

### No legacy string-args builders

The old `tc::builders::{class,qdisc,filter,action}` modules and
the per-kind `tc::options/<kind>` parsers were deleted in 0.15.0.
Don't add new stringly-typed `add_class(kind, &[&str])`-shaped
methods to bring them back — extend typed configs with
`parse_params` instead. See
[`docs/migration_guide/0.14.0-to-0.15.0.md`](docs/migration_guide/0.14.0-to-0.15.0.md)
for the per-symbol migration table.

## Connections & namespaces

Canonical construction is the typed marker form:

```rust
use nlink::{Connection, Route, Generic, Wireguard};

let conn = Connection::<Route>::new()?;
let genl = Connection::<Generic>::new()?;
let wg   = Connection::<Wireguard>::new_async().await?;  // GENL: family resolution
```

For namespace-aware code, prefer `*_by_index` Connection methods
over `*_by_name` — the name variants read `/sys/class/net/` from
the host namespace, which is wrong inside a foreign netns. Build
the ifindex once via `conn.get_link_by_name("eth0").await?` and
pass it to subsequent calls.

```rust
// Any target: an ip-netns name, an open &Netns, a NetnsRef, a path, an fd
let conn = Connection::<Route>::new_in("myns")?;
// GENL families resolve their id inside the namespace
let wg = Connection::<Wireguard>::new_in_async("myns").await?;
```

**One spelling (0.32, #532).** Every entry point that works in a namespace
takes `impl Into<NetnsTarget>`:
- `Connection::new_in{,_async}`;
- the facade's `*_in` and `Stack`'s `*_in`;
- `ConnectionPool::new_in`;
- `MultiNsWatch::add`.

The older spellings (`namespace::connection_for*`,
`Connection::{for_namespace, new_in_namespace*}`, the facade's
`*_in_namespace(&str)`) were deprecated in 0.32 and removed in 0.34
(#1015). Don't add another spelling: take `impl Into<NetnsTarget<'a>>`. A `&str`
is always a name; a path is `Path::new(..)`.

`namespace::Netns` (0.32, #520) is the owned handle. It holds an fd, so
what it names cannot change under it (`NetnsId` is the nsfs dev + inode).
`Connection::new_in(&netns)`, `netns.run(|| …)` and `netns.socket(..)`
all work inside it. `conn.netns()` and `conn.sibling::<Q>()` recover it
from a connection. New namespace-aware code should hold a `Netns` rather
than re-resolve a name: a name can be deleted and reused.
`NetnsCommand` (`netns.command(cmd)`) spawns a process there, with the
`/etc/netns/<name>` overlay, a cgroup, `pdeathsig` and a detached mode
(#521).

File descriptors are `impl AsFd` in every public signature (#532). A
builder that keeps one until the request is sent duplicates it
(`VethLink::peer_netns_fd`, `BpfFilter::new`, `BpfAction::from_fd`).

The `nlink::lab` module (feature `lab`) provides `LabNamespace`
and `with_namespace` for integration tests + local CLI demos.
Drop deletes the namespace; failures `tracing::warn!`.

### Namespace-safe APIs

nlink provides `*_by_index` variants alongside `*_by_name` for
every resource lookup. The `_by_index` variants take a kernel
ifindex directly, so they're safe to call from any process mount
namespace — the index is always relative to the connection's
netns. The `_by_name` variants read `/sys/class/net/` from the
calling process's mount namespace, which is convenient for simple
cases but surprises inside foreign netns. **For namespace-aware
code (CNI plugins, multi-tenant managers, integration-test
harnesses that touch foreign netns), prefer the `_by_index`
variants — or pre-resolve names once via
`conn.get_link_by_name(...)` and pass the index to subsequent
calls.**

This is a deliberate design choice that distinguishes nlink from
`neli` and `vishvananda/netlink`, both of which leave namespace
handling to the caller — a documented footgun in
[Cilium issue #40280](https://github.com/cilium/cilium/issues/40280).
nlink's typed `InterfaceRef::Index(u32)` plus the per-method
`_by_index` variants make namespace-correct code natural to write.

If you want compile-time enforcement instead of "prefer", use
the `Index(_)` variant of `InterfaceRef` (or pass a `u32`
ifindex directly to methods that accept it) — the `_by_name`
methods become a deliberate convenience choice rather than a
default.

#### `util::ifname` sysfs reads — namespace policy

`util::ifname::{name_to_index, index_to_name, list_interfaces}`
read from `/sys/class/net/` in the **calling process's mount
namespace**. They are only used by the `bins/` CLI tools and
never by internal library paths. The audit script
`scripts/audit-sysfs-in-lib.sh` (wired into CI as a separate
gate) fails the build if a `/sys/class/net/` or `/proc/sys/`
read appears in `crates/nlink/src/netlink/` outside the
documented exceptions — currently only `sysctl.rs`, where
`/proc/sys/...` is the kernel-blessed way to read sysctls
from a process attached to a netns.

For library code touching foreign netns, the policy is:

1. Use `Connection::get_link_by_name` (netlink-based; ifindex
   resolved through `RTM_GETLINK` in the connection's netns).
2. Or use the `_by_index` API variants and pre-resolve the
   ifindex via the connection.
3. If a new file genuinely needs sysfs (e.g. ethtool fallback,
   diagnostics), add it to `ALLOWED` in
   `scripts/audit-sysfs-in-lib.sh` and document the rationale
   in a rustdoc comment.

### Connection diagnostics + sockopts

Two `Connection<P>` methods control kernel-side diagnostic
surfaces; both are silently no-ops on kernels that don't recognize
the underlying sockopt:

- `conn.enable_strict_checking(true)?` —
  `NETLINK_GET_STRICT_CHK` (kernel 5.0+). Validates dump filters
  against the running kernel's attribute set; surfaces
  client/kernel-version mismatches as errors instead of silent
  misbehavior. Off by default; opt in when developing against a
  specific kernel.
- `conn.set_ext_ack(true)?` — `NETLINK_EXT_ACK` (kernel 4.12+).
  **On by default** — disabling is rarely useful. When on (and
  the kernel cooperates), error responses carry human-readable
  TLVs that nlink parses and stitches into the error's `Display`
  output. Example: `errno = 22 (EINVAL)` becomes
  `"attribute IFLA_MTU rejected: value 0 out of range (at request
  offset 24)"`. See `Error::ext_ack`.

### Concurrency (0.19 F1 fix + opt-in dispatcher mode, #134)

`Connection<P>` is `Send + Sync` and safe to share across tokio
tasks via `Arc<Connection<P>>`. Every request/response method
acquires an internal `tokio::sync::Mutex` so concurrent callers
serialize cleanly instead of racing on `recv_msg`. Trade-off:
shared-`Arc<Connection>` requests run in sequence rather than
in parallel. For true parallel throughput use
`ConnectionPool<P>` — each task gets its own connection (and
its own kernel-side socket queue, which the kernel processes
in parallel).

**Every public future is `Send` (#884).** A `pub async fn` lives in an
impl block marked `#[nlink_macros::send_futures]`, or carries it itself
when it is a free function. In test builds that gives it a checker: the
function's own parameters, borrowed as it borrows them, and a requirement
that its future be `Send`. `scripts/audit-send-futures.sh` fails the
build on a `pub async fn` without one. #879 shipped eight reconcile
entry points that no caller could `tokio::spawn`, and no test could tell.
A future that is not `Send` on purpose takes
`#[send_futures(skip = "why")]`. None is today.

**Stream-shape APIs hold the lock for their lifetime — in the
default mutex mode.** `conn.events().await`,
`conn.into_events().await`, `conn.dump_stream::<T>(...).await?`
and the `*_with_resync` constructors are **async** (0.19 Finding
B). On a plain connection a long-lived events subscriber blocks
concurrent requests until dropped — use a second Connection,
`ConnectionPool`, or **`with_dispatcher()`** (below), which lifts
this restriction entirely.

**Opt-in dispatcher mode (`with_dispatcher()`) — #134.** The
per-Connection `Dispatcher` ships a per-`nlmsg_seq` background
recv-driver. Opt a connection in with
`Connection::<P>::new()?.with_dispatcher()` and a single driver
task owns recv and demultiplexes every frame: unicast responses
to per-seq channels, multicast (`seq == 0`) frames to event
subscribers. The payoff — **events and requests on the same
connection no longer serialize**, the exact F1 regression #134
was filed for. `events()`/`into_events()`, `dump_stream`, the
GENL `dump_typed_stream`, and the mixed subsystems
(xfrm/netfilter/ethtool/`command`/`batch`) all work in this mode;
single-message unicast requests **pipeline** instead of waiting on
the mutex.

Two constraints survive because the kernel imposes them, not the
library: **dumps still serialize** per socket (`netlink_dump_start`
→ `EBUSY` on a 2nd in-flight dump — the dump-serialization lock is
held for a dump's lifetime even in dispatcher mode), and for
genuinely parallel dumps you still want `ConnectionPool<P>` (one fd
per task, kernel-parallel).

**The default stays the mutex — deliberately.** A plain
`Connection<P>` serializes request/response through an internal
`tokio::sync::Mutex` (the 0.19 F1 fix). This keeps the simple
one-shot path lean (no background task, no runtime-context
requirement). `with_dispatcher()` is the **concurrency opt-in**;
reach for it when one connection must serve a long-lived event
stream *and* concurrent requests. The mutex also remains the
correct per-socket serialization for the single-reader subsystems
(sockdiag/audit/nftables/nl80211/devlink/…), whose only operations
are dumps that must serialize anyway.

```rust
// Default: shared Connection across tasks — serialized but correct,
// and lean (no background driver).
let conn = Arc::new(Connection::<Route>::new()?);
for _ in 0..16 {
    let c = conn.clone();
    tokio::spawn(async move { c.get_links().await });
}

// Opt-in dispatcher: events + requests on ONE connection coexist.
let conn = Arc::new(Connection::<Route>::new()?.with_dispatcher());
conn.subscribe_all()?;
let mut events = conn.events().await;          // long-lived subscriber…
let links = conn.get_links().await?;           // …doesn't block this request

// Parallel dump fanout: still the pool — each task gets its own fd.
let pool = Arc::new(ConnectionPool::<Route>::new(8)?);
for _ in 0..16 {
    let p = pool.clone();
    tokio::spawn(async move { p.acquire().await?.get_links().await });
}
```

## Errors

All public methods return `nlink::Result<T>`. The error type is
`nlink::Error`; recovery is via `is_X()` predicates rather than
matching variants directly — see `crates/nlink/src/netlink/error.rs`.

```rust
match conn.del_qdisc("eth0", TcHandle::ROOT).await {
    Ok(()) => {}
    Err(e) if e.is_not_found() => {}        // also: is_already_exists,
    Err(e) if e.is_busy() => {}             //  is_permission_denied,
    Err(e) if e.is_invalid_argument() => {} //  is_no_device,
    Err(e) if e.is_timeout() => {}          //  is_not_supported,
    Err(e) => return Err(e),                //  is_network_unreachable
}
```

`Error` is a struct, one pointer wide (#526): `kind()` classifies it,
`detail()` says where it came from (`ErrorDetail::Kernel { errno,
ext_ack, .. }`, `Io`, `QdiscNotFound`, …), and `context()` lists what
was being done, outermost first. `with_context` / `ResultExt::context`
keep a context on **every** error, so messages read like
`"add_link(veth0, kind=veth): File exists (errno 17)"`. Construct with
the helpers (`Error::invalid_message`, `Error::from_errno`,
`Error::from(io_err)`, `ErrorDetail::X { .. }.into()`), never by
naming a variant on `Error`.

- **The object.** `err.object()` names what failed (`ErrorObject`: link,
  address, route, qdisc, WireGuard peer, sysctl, …). A declarative apply
  sets it per step, and `ApplyError` serializes kind, errno, ext-ack,
  context and object.
- **The request.** A kernel error records the request type it refused,
  and `kind()` reads the errno against it. `ESRCH` to a route delete is
  `NotFound`.
- **Keep the source.** A new error site keeps the source error:
  `Error::from(io_err).with_context("remove namespace file …")`. Never use
  `invalid_message(format!("…{e}"))` around something that has an errno.
  That made `is_busy()` false for a busy namespace (#526). **Operation timeout defaults to 30 seconds**
(Plan 171 — closes the "hidden hang" class). Override with
`Connection::timeout(Duration)`; opt out (rarely useful) with
`.no_timeout()`. The default surfaces any kernel response
anomaly as a timeout (`e.is_timeout()`) instead of an indefinite block.

## Recv-loop shape (canonical)

Every netlink response-reading loop in the lib follows the same
shape. Two structural requirements every new loop MUST meet —
both surfaced by the 0.16 cycle's CI hang (`send_batch` lacked
the seq filter; took 22 min of GHA wall-clock + 3 push-iterations
to localize):

1. **Filter by `nlmsg_seq`** before any other check. The kernel
   may deliver stale responses from earlier requests on the same
   fd, or multicast notifications interleaved with unicast
   replies. `if header.nlmsg_seq != seq { continue; }` is
   mandatory.
2. **Terminate on the right marker.** Dumps terminate on
   `NLMSG_DONE`. Batch commits (`NFNL_MSG_BATCH_*`) terminate
   on the **last operation's answer specifically** — the ACK the
   batch requests, or its error — not the first per-op ACK, which
   can fire mid-batch and leave the loop thinking the batch is
   done. Not BATCH_END's ACK either: the kernel only answers
   BATCH_END from Linux 6.10.

Canonical template:

```rust
let seq = self.socket().next_seq();
let mut session = self.recv_session_dump(seq).await;
// ... build + send request, tracking start/end seqs for batches ...

loop {
    // Per-frame deadline (30s default), reset by every frame — an
    // inactivity timeout, not a total budget, so a large dump that is
    // streaming steadily does not trip it (#272).
    let data = session.recv_with_timeout(self).await?;
    let mut done = false;
    for msg in MessageIter::new(&data) {
        let (header, payload) = msg?;
        // One classifier: seq filter, NLM_F_DUMP_INTR, ACK vs error,
        // and NLMSG_DONE's *result code* — which a dump that gave up
        // reports only in that payload (#267, #271).
        match classify(header, payload, seq) {
            Classification::SkipSeq | Classification::Ack => continue,
            Classification::Error(e) => return Err(e),
            Classification::Done(result) => {
                result?;
                done = true;
                break;
            }
            Classification::Data { payload } => { /* ... accumulate ... */ }
        }
    }
    if done { break; }
}
```

`netlink/dump_frame.rs` owns the classification;
`scripts/audit-dump-termination.sh` fails the build on a hand-rolled
`is_done()` outside it. The two `poll_next` drainers and the three
hand-decoded walkers call `done_result` inline instead — they have no
await point, or migrating their parse path would change behaviour —
and the audit's allowlist says so per entry.

**Errors leave stamped (#718).** The socket stamps its own I/O errors with
its protocol and namespace label (`NetlinkSocket::stamp`), and
`Connection::with_timeout`, the `send_*` primitives and the dump and event
streams stamp whatever leaves them. A new loop that runs outside all of
those stamps its errors itself, or `Error::netns()` goes quiet on that path:
`netns::errors_name_the_namespace_they_came_from` checks one of each.

**Batch commits are not dumps.** They terminate on the last operation's
answer, not on the first per-op ACK, and `NLMSG_DONE` there is an error
(#209). The kernel queues every error before that answer: a failed
commit at the *first operation's* seq (BATCH_BEGIN is pulled off the skb
first), then the operations' replies in batch order. An error at
BATCH_BEGIN's seq is the kernel refusing the whole batch, and nothing
follows it. The batch also asks the first operation's ACK: a refused
operation gets its error *instead of* its ACK, so an error followed by an
ACK at the same seq was the commit's (#868). `BatchReplies` in
`nftables/connection.rs` has the order. A loop that drains what the kernel
queued uses `RecvSession::recv_queued`, which in dispatcher mode lets the
driver read the socket dry (`Dispatcher::settle`) before it calls the
channel empty.

*(The template used to name a `recv_with_timeout` that did not exist —
zero occurrences crate-wide — so code written by following it did not
compile. It exists now, on `RecvSession`, with the per-frame semantics
the name always implied.)*

## Parser robustness

Defensive parsing policy for any code that walks attribute
chains or fixed-size structs out of kernel response bytes.
Plan 193 (0.19) pinned the conventions; the audit scripts
under `scripts/audit-recv-loop-error-handling.sh` enforce
them.

Three rules. Future parsers MUST follow all three.

1. **Accept-larger-than-expected on fixed-size structs.**
   Use `if buf.len() < EXPECTED_SIZE { error }`, NOT
   `if buf.len() != EXPECTED_SIZE { error }`. The kernel
   grows struct-typed attributes over time
   (`IFLA_INET6_CONF` is the canonical example —
   netlink-packet-route #232 tracked the bug class). Read
   the prefix, ignore trailing bytes.

2. **Pathological-length input guards on header-driven
   loops.** Any chain walker that reads a length-field from
   each entry header must:
   - Validate `entry_len >= MIN_HEADER_SIZE` on entry; skip
     remainder if not (prevents slice-index panic).
   - Treat `entry_len == 0` as end-of-chain or skip-and-log;
     never let `offset` fail to advance (prevents infinite
     loop). The bug class tracks
     netlink-packet-route #152.

3. **Recoverable per-message parse failures.** Event
   parsers (`impl EventSource for *`, `parse_*_event`
   dispatchers) that walk `MessageIter::new(data)` MUST
   silently skip parse errors rather than propagating via
   `?`. Use:

   ```rust
   for (header, payload) in MessageIter::new(data).flatten() { ... }
   // OR
   for msg_result in MessageIter::new(data) {
       let Ok((header, payload)) = msg_result else { continue };
       ...
   }
   ```

   One malformed frame from a future kernel MUST NOT kill a
   long-lived multicast subscriber. Tracks neli #305.

The `scripts/audit-recv-loop-error-handling.sh` CI gate
greps for `?` operator inside `MessageIter` walking loops in
event-parser contexts and fails on hits. New parsers
inherit the policy.

## UAPI constants

Because nlink owns its wire format end to end, every attribute id,
message type and enum value in the crate was hand-transcribed from
a kernel header. That is a transcription task, and transcription
drifts — silently, because the kernel accepts a well-formed
message that names the wrong attribute. The 0.25.0 cycle found
**eight** such drifts; the worst (#196) meant `ethtool` link speed
read as `None` on every interface, forever, with no error anywhere.

`scripts/audit-uapi-constants.sh` (CI gate, #232) diffs every
`#[repr(uN)]` enum in `crates/nlink/src/`, every enum declared through
the GENL derives (`#[genl_attribute/command/enum(repr = "uN")]`), and
every `pub const` the kernel names verbatim against `/usr/include/linux`
on every PR, private constants included: 1033 discriminants across
108 enums, and 2060 consts, today. **Every such enum must be
classified:**

- mapped to its kernel prefix in `scripts/audit-uapi-constants.map`
  (with `Variant -> KERNEL_SUFFIX` overrides where the names don't
  line up, or `Variant -> !skip` for an nlink sentinel), or
- declared nlink-only in `scripts/audit-uapi-constants.allowlist`,
  **with a reason**.

An unclassified enum fails the build: an unclassified enum is an
unchecked one. Be suspicious of allowlist entries — "there's no
header constant for it" is exactly what a drifted enum would say.
`scripts/test-audit-uapi-constants.sh` is the self-test companion;
it reconstructs the real drifts and asserts the gate catches them.

**The kernel's YNL specs are a second source (#167).** 16 of them, from
v7.2, are vendored in `third_party/ynl-specs/` with per-file sha256s in
`SOURCE`. `scripts/audit_uapi_ynl.py` derives their constants by the
kernel generator's naming rules. A spec covers what the host's headers are
too old for: ovpn and net_shaper on a 6.12 host, and anything newer than
its kernel. A spec that disagrees with a header fails the build, unless
the constant is listed in `audit-uapi-constants.ynl-quirks` with a
reason. A spec edited by hand fails its hash; update the specs only
through `scripts/vendor-ynl-specs.sh <tag>`. The audit needs PyYAML, and
fails rather than skip without it. A constant a spec defines does not go
in `audit-uapi-constants.newer`; that file is for what no spec covers.
`python3 scripts/audit_uapi_constants.py --coverage` prints, per spec and
per attribute set, enum and op list, how much of each family nlink
mirrors: a quick map of what is not implemented, or implemented under
names the audit cannot resolve.

## Observability

Every Connection method, every netlink request/ack/dump cycle
(TRACE), every connection lifecycle event (INFO), every GENL
family resolution (INFO), every multicast event (TRACE), and
every recipe-helper apply (INFO) emits a `tracing` span. Spans
cost nothing without a subscriber.

```bash
RUST_LOG="nlink::netlink::impair=info,nlink::netlink::connection=warn"
RUST_LOG="nlink[method=add_qdisc]=debug"      # one method by name
RUST_LOG=nlink=trace                          # everything
```

Full conventions in `docs/observability.md`.

## Cookbook

Every recipe under `docs/recipes/` is **compiled**: `src/recipe_doctests.rs`
pulls each file in with `#[doc = include_str!]` under `#[cfg(doctest)]`, so
rustdoc builds every fenced Rust block as a doctest (#319). A block that is a
fragment or a diagram is ```` ```text ````; anything marked `rust` has to
compile. This replaced `audit-recipe-drift.sh`, a grep for known-stale
shapes — every pattern it looked for is a compile error now. When you write
a recipe, add its module to `recipe_doctests.rs`. The same file compiles the
living documents outside `docs/recipes/`: `docs/library.md`,
`docs/observability.md` and `README.md` (#449). When they were not compiled,
39 of their 40 blocks stopped building, and some described APIs nlink never
had. In the README, put scaffolding in visible code rather than on `# `
lines: crates.io and the forge show hidden lines raw. The migration guides
stay uncompiled on purpose, because their "before" code is the old API.

When the user asks "how do I X" and X is one of these, link the
recipe rather than re-synthesizing:

- [`per-peer-impairment`](docs/recipes/per-peer-impairment.md) —
  per-destination netem on shared L2 (HTB + flower + netem).
- [`bridge-vlan`](docs/recipes/bridge-vlan.md) — VLAN-aware bridge,
  trunk/access ports, VXLAN VLAN-to-VNI.
- [`bidirectional-rate-limit`](docs/recipes/bidirectional-rate-limit.md)
  — HTB egress + IFB ingress via `RateLimiter`.
- [`wireguard-mesh`](docs/recipes/wireguard-mesh.md) — 3-node mesh
  in `nlink::lab` namespaces.
- [`multi-namespace-events`](docs/recipes/multi-namespace-events.md)
  — `StreamMap` fan-in across N namespaces.
- [`per-process-bandwidth`](docs/recipes/per-process-bandwidth.md) —
  unprivileged per-socket/process/cgroup TCP goodput from sock_diag
  polling: kernel-side `FilterExpr` pre-filtering +
  `SocketRateTracker` + `SocketOwnerMap`/`CgroupPathMap` (0.24+;
  TCP-only — UDP diag has no byte counters).
- [`conntrack-programmatic`](docs/recipes/conntrack-programmatic.md)
  — ctnetlink mutation + multicast NEW/DESTROY events.
- [`nftables-stateful-fw`](docs/recipes/nftables-stateful-fw.md) —
  table/chain/rule plumbing + atomic transactions.
- [`nftables-declarative-config`](docs/recipes/nftables-declarative-config.md) —
  declare a whole ruleset, `cfg.diff(&conn)` + `diff.apply(&conn)`
  (atomic single-batch commit) + `apply_reconcile` for concurrent
  mutators. Mirror of `NetworkConfig` for nftables. The `nft` bin
  demos it as `nft reconcile <file>` / `nft diff <file>` (desired-state
  DSL → diff → apply; #109). For the interface-side `NetworkConfig`,
  the `serde` feature gives a validating JSON/YAML round-trip
  (`NetworkConfig::from_json_str`; #108) — see
  [`docs/library.md`](docs/library.md#declarative-network-configuration).
- [`nftables-sets-maps`](docs/recipes/nftables-sets-maps.md) — sets of
  addresses/prefixes/ports/concatenations, rules that fill sets with
  timeouts (`update @seen`), verdict and value maps, named counters /
  quotas / limits and object maps; imperative and declarative.
- [`ipset-to-nftables`](docs/recipes/ipset-to-nftables.md) — every ipset
  type/option and `-m set` / `-j SET` construct mapped to its nlink call,
  plus a worked ipset + iptables → `NftablesConfig` migration.
- [`define-your-own-genl-family`](docs/recipes/define-your-own-genl-family.md)
  — declare a complete custom GENL family in ~30 lines via
  `nlink-macros` (`#[genl_family]` + `#[derive(GenlMessage)]` +
  `conn.send_typed(req).await?`).
- [`dpll-monitor`](docs/recipes/dpll-monitor.md) — enumerate
  clock-synchronization hardware (SyncE / PTP / GNSS) via
  `Connection<Dpll>`, push-based event stream
  (`subscribe_monitor()` + `DpllEvent` via `EventSource`), detect
  holdover acquisition, diagnose lock loss via
  `DpllLockStatusError`. Telco-RAN / time-sync / SmartNIC
  control-plane use case (0.16+).
- [`tx-hw-shaping`](docs/recipes/tx-hw-shaping.md) — TX hardware
  shaping (per-NIC, per-queue, or scheduler-node bandwidth/burst/
  priority/weight) via `Connection<NetShaper>` (kernel 6.13+).
  Capability handshake via `get_caps` before `set_shaper` so
  drivers with partial support don't surprise you. Telco /
  SmartNIC / SR-IOV multi-tenancy use case (0.16+).
- [`openvpn-dco`](docs/recipes/openvpn-dco.md) — OpenVPN 2.7
  data-channel offload via `Connection<Ovpn>` + the declarative
  `OvpnConfig` mirror of `WireguardConfig`. Peers + AEAD keys
  installed in-kernel; atomic `key_swap` rekey cutover;
  multicast `peer-del-ntf` / `key-swap-ntf` / `peer-float-ntf`.
  Kernel 6.16+ (0.21+, Plan 197).
- [`events-with-resync`](docs/recipes/events-with-resync.md) —
  ENOBUFS-resilient event loop (`ResyncedEvent`, resync markers,
  `into_events_with_resync`) + the `ResyncStreamExt`/`ReflectExt`
  combinators and the `Store` watch-cache.
- [`nftables-watch-with-resync`](docs/recipes/nftables-watch-with-resync.md)
  — subscribe to nftables multicast events and recover from ENOBUFS
  via resync redump.
- [`xfrm-ipsec-tunnel`](docs/recipes/xfrm-ipsec-tunnel.md) — IPsec SA/SP
  setup + the `Connection<Xfrm>: EventSource` monitor stream.
- [`netdev-lifecycle`](docs/recipes/netdev-lifecycle.md) — join
  rtnetlink + uevents into one typed netdev stream keyed on the
  `IFINDEX=` net uevents carry, mirrored into a `Store` watch-cache
  (`NetdevLifecycle`, #253). Pairs with `UeventFilter` (#251) for
  kernel-side uevent prefiltering and `util::uevent_trigger` (#252)
  for the re-enumeration that stands in for the dump uevents don't
  have.
- [`connection-pool`](docs/recipes/connection-pool.md) — `ConnectionPool<P>`
  for kernel-parallel dump fan-out (one fd per task).
- [`cgroup-classification`](docs/recipes/cgroup-classification.md) —
  cgroup-based TC classification.
- [`nft-mark-tc-classification`](docs/recipes/nft-mark-tc-classification.md) —
  nftables decides, TC shapes: `Rule::set_priority` (HTB leaf, no
  filter), `set_mark_masked` + `FwFilter`, connmark save/restore, and
  `clamp_tcp_mss{,_to_pmtu}` on the same path.
- [`replay-testing`](docs/recipes/replay-testing.md) — record a
  connection's traffic once as root, replay it in unit tests with no
  kernel (`nlink::replay`, feature `replay`, #168).
- [`error-handling-patterns`](docs/recipes/error-handling-patterns.md) —
  `is_X()` recovery predicates + typed not-found variants.

Per-subsystem runnable examples live under
`crates/nlink/examples/`: `genl/{wireguard,macsec,mptcp,ethtool_*,
nl80211,devlink,dpll,net_shaper,ovpn}.rs`, `macros/define_taskstats.rs`,
`netfilter/{conntrack,conntrack_events}.rs`, `pool/parallel_dump.rs`,
`{audit,bridge,config,connector,diagnostics,events,fib_lookup,
impair,lab,namespace,nftables,ratelimit,reflector,route,selinux,
sockdiag,uevent,xfrm}/`. Read these directly when learning a subsystem;
every shipped example is registered + builds clean under
`cargo build --workspace --all-targets` (the
`audit-example-registration` CI gate enforces zero orphans).

**Convention — every example .rs MUST be registered in
`crates/nlink/Cargo.toml`.** Cargo only auto-discovers examples
at the top level of `examples/`; any file in a subdirectory
(`examples/route/foo.rs`, `examples/genl/bar.rs`, …) is invisible
to `cargo build --workspace --all-targets` unless declared as an
`[[example]] name=… path=…` block. Skipping the registration means
the example bit-rots silently against API changes.
`scripts/audit-example-registration.sh` enforces the convention;
run it locally before merging a new example.

## Doc examples

**A doc example compiles.** `no_run` when it needs a kernel, which is
nearly always; plain when it can actually run. `text` is the escape
hatch, for a block that is not Rust — a wire-format sketch, a `tc(8)`
command line, an illustration of a private helper a doctest cannot call.
`compile_fail` and `should_panic` are fine: rustdoc compiles both.

**Never ```` ```ignore ````.** `scripts/audit-doc-examples.sh` fails the
build on one. 508 had accumulated by 0.26, which is long enough for the
documentation to describe a library that no longer exists: `add_qdisc`
called with three arguments, `"100mbit"` where `Rate` is required,
`rip_tuntap::{TunTap, Mode}` (the crate's name three renames ago),
`nlink::netlink::protocol::Route` (a private module), `events()` called
synchronously five releases after it went async. Every one of those is a
reader following the documentation into a compiler error.

Converting them also found five *library* bugs the examples had been
documenting around — methods that overflowed rustc's recursion limit in
a caller (#310, #315), a filter that could not carry actions (#313), and
two argument types the public API could not name or produce (#316,
#317). An example that compiles is a test of the API's shape, not just
of its prose.

Hidden lines (`# `) carry the setup — a connection, an ifindex, a key —
so the visible body stays the example the reader came for. Both feature
sets are checked: `cargo test -p nlink --doc` in the `test` job and
`cargo test -p nlink --all-features --doc` in `test-all-features`, since
40 examples are feature-gated and the default job never saw them.

## Active work

**0.34.0 shipped 2026-12-13** (`0.34.0` tagged — bare, no `v`; both crates
on crates.io). Narrative in `CHANGELOG.md ## [0.34.0]` +
`docs/migration_guide/0.33.0-to-0.34.0.md`. It started from a review of the
whole library before the release (#1019), which filed 65 bugs (#926–#989,
#1018) and 25 small features (#990–#1014). The cycle closed all 90; it
took 37 PRs over two days, and before the fixes it rebuilt the workflow so
that a run of PRs is cheap:
- **Landing:** changelog fragments and `scripts/land-pr.sh` (#1020), and
  the migration guides on the union merge driver (#1038).
- **Tests first:** a `known_bug!` marker for 44 of the bugs before any fix
  (#1021), the skip ledger and the coverage ratchet (#1024).
- **CI:** it runs the jobs a change needs (#1026), and the integration suite
  runs under nextest, in parallel (#1028).
- **What CI cannot run:** the cut runs the host-root tests (#1022) and the
  tests on simulated hardware, in a VM (`scripts/sim-lane.sh`, #1060,
  #1062).

Lessons to carry:
- **A method no test calls is where the bugs are.** Most of the 65 were in
  public methods no integration test named. The coverage ratchet stops new
  ones, and its baseline went from 402 functions to 324.
- **Make the pipeline cheap before the batch.** Every PR waits for CI and a
  review, in series, and a branch must be up to date to merge. The CI
  changes landed before the fixes, one PR in CI at a time.
- **A checklist item with no device is never walked.** netdevsim made the
  release checklist's devlink-rate item walkable. Walking it found that no
  VF's rate could ever have been set (#1061). The same lane confirmed #977
  and #979, fixed the day before against hand-written bytes alone.
- **A kernel buffer promises no alignment.** Reading a fixed struct by
  reference refused or misread one at an odd offset; they are read by value
  now (#1049).

**0.33.0 shipped 2026-10-23** (`0.33.0` tagged — bare, no `v`; both crates
on crates.io). Narrative in `CHANGELOG.md ## [0.33.0]` +
`docs/migration_guide/0.32.0-to-0.33.0.md`. It started from
stream-marker's review of 0.32 (#889) and finished #708's typed nftables
redesign, in 22 PRs:
- **stream-marker's fixes:** a conntrack delete that flushed the table
  (#878), per-family flushes that flushed both (#880), unspawnable
  reconciles (#879), route typos that became default routes (#881).
- **Its requests:** `ConntrackFilter` (#882), `flush_chain` (#886),
  `NLINK_TEST_STRICT_ROOT` (#885), and a compile-time `Send` check on every
  public future (#884).
- **Chains:** a chain is a `ChainKind`, `Regular` or `Base(BaseChain)`.
- **Rules:** a rule body is a `RuleSpec`. `lower` is the only encoder, and
  `RuleSpec::lift` reads a kernel rule back, checked by lowering it again.
- **The diff:** `NftablesDiff` is `changes: Vec<NftChange>` of
  `Change<T>`, each side a kernel read-back (`NftX::from_kernel`), plus
  `blocked: Vec<Blocked>`. The batch plan `apply` sends is crate-private.
  Every debug build checks that the changes cover that plan exactly.

Lessons to carry:
- **A delete that names too little is a flush.** The kernel finds a
  conntrack entry by its tuple and took an id alone, or no tuple, for every
  entry; a filter it does not apply to a delete does the same. The test
  deleted the only entry in its namespace, so it could not tell. Seed what
  must survive next to what must go.
- **Spawn what a daemon spawns.** Eight reconciles shipped unspawnable
  because no test put one in `tokio::spawn`; clippy's `future_not_send`
  checks modulo lifetimes and never fired.
- **Let the reference tool be the oracle.** nft installed the corpora and
  answered which chain shapes exist; nlink's lift, lower and print had to
  agree with it byte for byte, under both nft versions CI and the host run.

**0.32.0 shipped 2026-10-14** (`0.32.0` tagged — bare, no `v`; both crates
on crates.io). Narrative in `CHANGELOG.md ## [0.32.0]` +
`docs/migration_guide/0.31.0-to-0.32.0.md`. The redesign release: #534's
redesigns, in 190 PRs.
- **Namespaces:** `Netns`, `NetnsTarget`, `Connection::new_in`,
  `NetnsCommand`.
- **The error model:** `Error` is a one-pointer struct with `kind()`,
  `detail()`, `context()` and `object()`.
- **`NetworkConfig`:** ownership, recreate and purge
  (`PlanOptions::previous`, `RecreatePolicy`, typed `Blocker`s).
- **Declarative TC:** `QdiscSpec`, and `NetworkConfig::tc` trees.
- **The plan/apply split:** `PlanOptions`/`ExecOptions`, `Plan`,
  `StackPlan`.
- **nftables:** typed statement decoders, NAT, comments,
  `RulesetSnapshot` and `TableMode`.
- **And:** `AsFd` throughout, NFLOG, hwsim and mesh, `get_stats64_all`
  and `RateSampler`, `blocking::Connection`.

The 2026-10-12 run worked through every open issue after #534:
- **The undo** puts back everything an apply changes. Since #649 that
  covers kind parameters, replaced qdiscs, TC trees, re-add reasons and
  serializable plans; since #745, a deleted link too, read back as
  declarations with everything on it.
- **The errors** say which namespace and which object they are about
  (#718).
- **Declarative TC** gained HFSC/DRR/QFQ, trees in JSON, the recipes as
  declarations, and an undeclared tree kept across a recreate (#645).
- **nftables** gained the later statements and objects (#703); the nest
  schema and family-aware guards took the safe half of #708.
- **Telemetry** (#166): the netdev family, `ethtool -T`, a link's PHYs,
  per-CPU SAs and AccECN.
- **Tooling:** `replay` (#168), the YNL spec gate (#167) and
  `ip vrf exec` (#257).

#708's typed redesigns (`ChainKind`, `RuleSpec`/`lift`, `Change<T>`) moved
to the 0.33 cycle. #747 moved `nlink-config` from the deprecated
`serde_yaml` to `serde_norway`, its maintained fork, just before the cut.

The 2026-10-13 run swept tc(8) parity across every kind. Each action,
qdisc, class and filter kind's tc lines were installed through `tc` and
through nlink's `parse_params`, and the `tc -d` output compared, with every
failure collected (`every_*_kinds_lines_install_as_tcs`). It found:
- **Five things that never installed:** red and choke, missing their STAB
  (#819); taprio, whose entries were nested as the wrong attribute (#823);
  route filters, with handle 0, and a mark-only u32 (#825); and a u32
  ematch, with a 12-byte key (#828).
- **Values that went out wrong with no error:**
  - skbmod and ife byte order (#816);
  - a tunnel_key's key id (#811);
  - u32 match values read as hex (#831);
  - sfb's times read as microseconds and its unset fields sent as 0
    (#820);
  - red's probability read as a percentage (#819).
- **About sixty of tc's own words refused** (#817, #820, #826, #829), and
  most of tc-flower(8) (#827).

Lessons to carry:
- **Install it both ways, for every kind.** The parity tests that existed
  covered the kinds a bug had been filed against; the sweep covered every
  kind and found the rest at once. A kind no test installs can be one the
  kernel refuses outright. Read the reference tool's source, not its man
  page, and compile its arithmetic as an oracle for what the kernel never
  dumps back (RED's STAB, from `tc_red.c`).
- **A dump answers in the kernel's terms.** Under a VLAN tag a flower's
  `TCA_FLOWER_KEY_ETH_TYPE` reads back as the innermost protocol, so a
  declared VLAN filter could never have converged; a convergence test for
  each new key found it (#827). And flow's hash mode is `EOPNOTSUPP` outside
  the initial user namespace, which only the rootless lane showed.
- **A counter in a before/after comparison is a flake waiting for
  load.** One test compared HTB's `direct_packets_stat` (#771). Under load
  it failed one CI run in three and never alone, and it cost four PRs a
  rerun each before CI's exact command in podman named it.
- **A thread that exits inside a namespace holds it a moment longer.**
  `join` returns when the kernel clears the thread's TID, before it
  releases the thread's namespaces. So `Netns::pids` right after a `run`
  could list the caller, and a handle's worker, never joined, held it
  longer (#797). It failed one CI run in three and never on the host. A
  probe PR whose workflow posted its own failures back to the PR named the
  test, and busy-looping every CPU reproduced it.
- **A dump is not a request.** The kernel echoes a route's nexthop
  gateway and device next to its nexthop id (`nexthop_compat_mode`), and a
  request may not send both (#769). A read-back strips the echo. And a
  dump does not filter by what its request names unless its handler says
  so: ethtool's default dump answered for every device, and a getter
  sent as one read `lo` (#754, #773); `unix_diag_dump` ignores the inode
  (#776); a TC class or filter dump with no interface is empty (#778). A
  sweep for dumps that name one object found three of these at once, and
  one for read-backs sent to the kernel again found four more: an echoed
  nexthop encap (#769), an address read back bare (#781), a tunnel's
  output key never compared (#782), a qdisc's tree lost on undo (#783).
  One for fields a comparison or a create skipped found five: a multipath
  hop's IPv6 gateway (#786), a route's protocol on undo (#783), a tunnel's
  MAC and a vti's MTU at create (#788), an HTB class's quantum, mpu and
  overhead (#789), a police's conform verdict and peakrate and a gact's
  random verdict (#791).
- **A sweep finds what one site hides.** Converting the BPF constructors
  to `AsFd` found that `from_pinned` had never opened a real pin (#710):
  bpffs refuses `open(2)`, and the only tests used a missing path.
- **A context that is dropped is worse than none.** `with_context` kept a
  context only on kernel errors. Every I/O, batch and validation error
  lost the "what was being done" that nlink-lab needed.

**0.31.0 shipped 2026-10-11** (`0.31.0` tagged — bare, no `v`; both crates
on crates.io). Narrative in `CHANGELOG.md ## [0.31.0]` +
`docs/migration_guide/0.30.0-to-0.31.0.md`. The nlink-lab release. nlink-lab
adopted 0.30.0, reviewed nlink from its side, and filed 76 issues (#534): 53
bugs, a docs issue and 22 redesigns and features. The cycle fixed all 53 bugs
and the docs issue and added four small features (#517, #524, #529, #531),
in 70 PRs. The redesigns move to 0.32.0.

Lessons to carry:
- **A suite can be large and still blind.** About 2400 tests missed those 53
  bugs. Nearly all of them were in four shapes no test had:
  - a declared value changed A→B in place;
  - a removal of something still referenced;
  - traffic through ingress or between namespaces;
  - an event that never came.

  The helpers in `tests/common/` exist for those shapes. A fix lands with a
  test that fails without it.
- **Read the kernel back through something other than nlink.** A diff that
  does not compare a field agrees with anything. A declared fq_codel
  `flows` change converged on every apply while the kernel kept the old
  value, by design since 0.28 (#361), until a transition test read it back
  with `tc` (#596).
- **A green lane can still be skipping.** 22 module-gated tests were not
  in the strict list, so CI could pass without running them (#600).
- **Count what the kernel counts.** fq_codel and sfq report each queued
  flow as a class, so "has classes" meant "is busy" (#596). Names, VLAN
  ids and percentages are checked as the kernel checks them (#598).

**0.30.0 shipped 2026-10-09** (`0.30.0` tagged — bare, no `v`; both crates
on crates.io). Narrative in `CHANGELOG.md ## [0.30.0]` +
`docs/migration_guide/0.29.0-to-0.30.0.md`. It started from external PR #246
(`meta mark set`, TCP MSS clamping, set size) and grew into the ipset
release. nftables gained:
- lookups by any field;
- interval and concatenated sets (rbtree and pipapo);
- timeouts and `dynset`;
- maps and verdict maps;
- named counters, quotas and limits with object maps.

Recipes: `nftables-sets-maps`, `ipset-to-nftables`. The public nftables types
were reshaped once (PR #386) so that all of it, and what comes next, is
additive. And the apply-twice discipline from 0.27 was finally applied to
every declarative layer: `network_config_echo.rs`, `wireguard_echo.rs` and
`recipes_echo.rs` and what fixing them turned up found 33 bugs outside
nftables (#398–#418, #424–#428, #431–#433, #436–#439, #447); the nftables
diff got order enforcement, derived keys and live-state-blind comparison
(#387–#390).

Lessons to carry:
- **Kernel source beats its headers.** `NFTA_SET_FIELD_LEN` is documented
  as bits and read as bytes.
- **A request is not the echo.** A dynset's `TIMEOUT`, a quota's `CONSUMED`
  and a limit's burst 0 → 5 all differ between what is sent and what is
  dumped; `WireForm::Echo` is where each asymmetry is recorded.
- **Timeouts live in jiffies.** They round down both ways; compare in 20 ms
  steps, which are whole jiffies at every `HZ`.
- **A sweep finds what one value hides.** TBF converged only at 1 mbit, the
  one rate every earlier test used.
- **Traffic, not just the dump.** Every new set kind is tested by counting
  packets through a namespace; a set that lists correctly can still match the
  wrong thing (an interval start with no end matches to the top of the key
  space).
- **Install it both ways and diff the kernel.** Putting 13 ordinary tc(8)
  flower lines through `tc` and `nlink-tc` and comparing `tc filter show`
  found three silent disagreements: number bases (#432, #447) and the
  ethertype taken from `protocol` (#433). A fourth, an 802.1AD TPID, does not
  appear in any dump; only traffic showed it.

**0.29.0 shipped 2026-10-01** (`0.29.0` tagged — bare, no `v`; both crates
on crates.io). Headline narrative in `CHANGELOG.md ## [0.29.0]` +
`docs/migration_guide/0.28.0-to-0.29.0.md`. A netem release, found
downstream: a fault lab's `loss 0.5% 25%` profile had dropped **nothing**
for every run it made, because netem's correlation lowers a small loss
probability instead of making loss bursty (#369). The real bursty-loss
generators, `loss gemodel` / `loss state`, could be read but not written
(#368). And the apply-twice test for them found that a netem replace keeps
every attribute it is not sent, so a declaration that dropped `rate` never
converged (#370).

Two lessons to carry. **Check semantics against the reference tool, not its
docs**: every loss-model value in the tests is what iproute2 6.15 put in the
kernel, and that is how two of nlink's own doc comments turned out to be
wrong. And **a test that only ever installs onto a fresh device cannot see
what a replace keeps**: every netem case so far had started from a new qdisc
or a different kind, so nothing ever removed an attribute.

**0.28.1 shipped 2026-09-18** (`0.28.1` tagged — bare, no `v`; both crates
on crates.io; 0.28.0 the same day). Headline narrative in `CHANGELOG.md ## [0.28.0]` +
`docs/migration_guide/0.27.0-to-0.28.0.md`. A small release with one
theme: **the declarative layer described things it could not do, and
diffed things the kernel does not echo.** `QdiscBuilder` offered no
setter at all for fq_codel, sfq or prio, so those kinds were "kernel
defaults or nothing" (#361); and `masq` rendered without the empty
`NFTA_EXPR_DATA` nest the kernel echoes, so every masquerade rule diffed
as changed forever (#362). Both surfaced downstream, not here — the
second as a consumer's CI drift gate that could never go green.

The lesson to carry: **a diff that no test asserts `is_empty()` on is not
tested.** `reconcile_idempotent_reapply_yields_empty_diff` existed and
used only `match_tcp_dport` rules, so no NAT expression was ever in an
is-empty assertion; `unchanged_declared_qdiscs_are_not_replaced_on_reapply`
existed and could only exercise kernel defaults for three of its kinds,
because nothing could set a value. Both bugs sat behind a green suite.

**The next cycle is open on `master`** — new work lands as a fragment under
`changelog.d/` (see "Landing a change") and is promoted to the next
`## [X.Y.0]` at cut time. The workspace version stays at the last release until a cycle's
first breaking PR bumps it (the cargo-semver-checks convention).

0.27.0 was the declarative-configuration cycle, and its lesson is narrower
than 0.26.0's but worth carrying: **almost every bug in it needed a second
`apply()` to show itself.** A declared netem was replaced on every reconcile
because the diff byte-compared `TCA_OPTIONS` the kernel never echoes back
(#346). A `Stack` created its WireGuard links after the addresses that needed
them (#330), and `ensure_devices` created them down, so the next layer's
routes failed `ENETDOWN` (#329). A purge skipped every table but main, so a
VRF route that left the config never left the kernel (#333/#335). Each is
invisible applying once to an empty namespace. **New declarative work gets a
test that applies twice and asserts the second diff is empty.**

The cycle also made the privileged CI lane real for the first time (#350,
#357). It had reported `success` for a year while failing 278 of 361 tests:
`continue-on-error: true` swallowed the step, the runner's containers ran
under an enforcing AppArmor profile that denied every `LabNamespace` bind
mount, and `/lib/modules` was not mounted so built-ins read as absent. The
runner grants `apparmor=unconfined` and mounts `/lib/modules` now; the job
gates, its module-guard step fails if that mount disappears, and six tests
that need root in the *initial* user namespace — the lane is rootless — skip
via `require_host_root!()` rather than failing. **A green integration job
means something as of 0.27.0; before it, it meant nothing.**

**0.26.0 shipped 2026-09-10** (`0.26.0` tagged; both crates on crates.io) —
narrative in `CHANGELOG.md ## [0.26.0]` +
`docs/migration_guide/0.25.0-to-0.26.0.md`, which leads with the silent
behaviour changes because there are eight of them. That cycle started from a
review that filed 25 bugs (#258–#282) and grew as fixing them surfaced more
(#286–#294, #300, #304, #310–#319) — 37 in all. Almost none was a logic error
in isolation; they were **places where nothing was checking**, which is why
four CI gates came out of it (`audit-uapi-constants` reads plain `pub const`s,
`audit-bytes-le` bans writers as well as readers, `audit-dump-termination`
keeps dump loops on the shared classifier, `audit-doc-examples` compiles the
documentation — converting 508 ```` ```ignore ```` blocks found 24 that no
longer built and five library bugs the examples had been documenting around).

**0.24.0 shipped 2026-07-03** (`v0.24.0` tagged; both crates on
crates.io) — narrative in `CHANGELOG.md ## [0.24.0]` +
`docs/migration_guide/0.23.0-to-0.24.0.md`.

Roadmap items from #170: #167 (the YNL spec gate) and #168 (record/replay)
landed in 0.32. #166 is open for what needs hardware to test: RSS context
lifecycle and the cable test.

Open follow-on work is tracked as forge issues, not in `plans/`.

Per-release upgrade guides:
[`docs/migration_guide/`](docs/migration_guide/README.md) — write
a new one when cutting any minor release; the README explains the
convention.

## Publishing

Two publishable crates as of 0.16: `nlink` and `nlink-macros` (the
proc-macro derives `nlink::macros::*` re-exports). Both bins set
`publish = false`.

**Publish nlink-macros FIRST** when cutting — `nlink`'s `Cargo.toml`
pins `nlink-macros` with `version = "..."` alongside the path dep
so `cargo publish -p nlink` resolves the dep on crates.io;
publishing nlink before nlink-macros fails with "no matching
version found."

Cut with `scripts/cut-release.sh X.Y.Z` — `--dry-run` first, which runs the
checks and prints every command without changing anything (#358). It walks the
flow the 0.27–0.29 cuts used, on this Forgejo forge with `fj`:

1. Pre-flight: `fj` signed in, clean tree on an up-to-date master, workspace
   version == X.Y.Z, no tag yet, fragments or a non-empty `[Unreleased]`, the migration
   guide for a minor release (and its row in the guides' README), README in
   sync. It runs the tests CI skips for want of host root
   (`scripts/host-root-tests.sh`, about 80 s, needs `sudo`). It lists the
   `known_bug!` markers still open and asks before going on with any.
2. A `release/X.Y.Z` branch with one commit `X.Y.Z`: the `changelog.d/`
   fragments folded into `[Unreleased]`, that promoted to `[X.Y.Z] - date`,
   plus the CLAUDE.md "Active work" update, made while the script waits.
3. `cargo publish -p nlink-macros --dry-run` (see the gotcha below).
4. Push, open "release: X.Y.Z", wait until every check passes (`--from 4`
   resumes a wait cut short).
5. Merge, then **check master has the release commit** — `fj pr merge` has
   printed "Merged" for PRs that never landed.
6. Tag the merge commit `X.Y.Z` (bare semver — a `v` tag does not fire
   `release.yml`, #249) and push it: `release.yml` creates the Forgejo
   release with the tarball and `SHA256SUMS`.
7. Dispatch `publish-crates.yml` on the tag (`allow_breaking=yes` for a
   minor): semver gate, then nlink-macros, then nlink, with the repository's
   `CARGO_REGISTRY_TOKEN`. It runs on the `ubuntu-24.04` lane, which can sit
   Pending for hours; the script waits for crates.io rather than read that as
   a failure.

The script confirms before every irreversible step (merge, tag, publish). It
does not touch the GitHub mirror. Manual equivalent for emergencies, with
`cargo login` done:

```bash
cargo publish -p nlink-macros
cargo publish -p nlink   # blocks until the index has nlink-macros
```

**Dry-run gotcha**: `cargo publish -p nlink --dry-run` will FAIL
unless the matching `nlink-macros` version is already on
crates.io. The dry-run checks against the live registry; the
publish order is "macros first, then nlink." Skip the
`nlink --dry-run`; rely on the macros dry-run + the real publish
sequence. `cut-release.sh` skips it automatically with a comment.

**Plan-file cleanup**: a `plans/` directory is per-cycle working
memory. When a cycle cuts + publishes, delete the whole thing in a
follow-up commit; the durable narrative lives in
`CHANGELOG.md ## [X.Y.Z]` + `docs/migration_guide/<from>-to-<to>.md`,
and any not-yet-implemented work becomes a GitHub issue before the
files go. (The 0.20/0.21 plan cycle was cleaned up this way — its
deferred items are tracked in #134–#137; earlier, the 0.16 → 0.17
transition deleted 23 0.16 plans + slimmed Plan 169 to its open
Phase 3.) When the next cycle opens, recreate `plans/` with a fresh
`INDEX.md`.
