# nlink migration guides

Per-release upgrade notes for downstream consumers. Each guide
covers the public-API differences between two adjacent releases —
what was deprecated, removed, renamed, or behaviour-changed, plus
the typed replacement to migrate to.

## Convention

One file per upgrade boundary, named `<from>-to-<to>.md`:

```
docs/migration_guide/
├── README.md                  ← this file
├── 0.13.0-to-0.14.0.md        ← upgrading from 0.13.0
├── 0.14.0-to-0.15.0.md        ← upgrading from 0.14.0
├── 0.15.1-to-0.16.0.md        ← upgrading from 0.15.1
└── 0.16.0-to-0.17.0.md        ← upgrading from 0.16.0
```

Files only exist for boundaries that have meaningful migration
work. Pure-additive releases skip a guide and are noted here
instead.

## What each guide covers

In rough order of importance to a downstream maintainer:

1. **Breaking removals** — symbols / modules / methods deleted in
   the new release. Include the typed replacement.
2. **Behaviour changes** — same signature but different runtime
   behaviour (e.g. an error path that used to be silent).
3. **New deprecations** — code that still works but will be
   removed in a future release. Include the planned removal
   release.
4. **Notable additive changes** — new APIs that supersede an
   older pattern but don't force a migration today.
5. **Worked examples** — at least one before/after diff per
   significant change so the migration is mechanical.

Things that **don't** need a migration-guide entry: bug fixes,
documentation updates, internal refactors, new examples /
recipes, performance work, dependency bumps.

## Index

| Boundary | Highlights |
|---|---|
| [`0.13.0-to-0.14.0`](0.13.0-to-0.14.0.md) | Mostly additive: typed-units rollout (25 `parse_params`), reconcile pattern, ctnetlink mutation. **One deprecation**: `nlink::tc::builders::*` and `nlink::tc::options/*` — actual removal shipped in 0.15.0. |
| [`0.14.0-to-0.15.0`](0.14.0-to-0.15.0.md) | **Major release.** The 0.14.0 deprecations are deleted: `tc::builders::*` and `tc::options/*` removed. Typed XFRM SA/SP CRUD, typed standalone-action CRUD. `bins/tc` behaviour changes for unknown kinds and partial-spec `del`. |
| [`0.15.1-to-0.16.0`](0.15.1-to-0.16.0.md) | **Substantial-but-mostly-additive.** MSRV bumped 1.85 → 1.95. Sealed-trait bounds on `Connection::<P>::new*` / `namespace::connection_for*` (turns family-id-not-resolved bugs into compile errors). `Error::Kernel*` gain `#[non_exhaustive]` for the new `ext_ack` field. New crate: `nlink-macros` (re-exported via `nlink::macros`). |
| [`0.16.0-to-0.17.0`](0.16.0-to-0.17.0.md) | **Small but two breaking nftables changes.** `Register` discriminants switched `8..=11` → `1..=4` (canonical `NFT_REG_x`); enum gained `#[repr(u32)]`. `NftablesDiff::rules_to_delete` tuple gained a chain field. Behaviour change: default 30-second operation timeout on every `Connection<P>` (opt-out via `.no_timeout()`). |
| [`0.17.0-to-0.18.0`](0.17.0-to-0.18.0.md) | **Purely additive.** No breaking changes. Driven by the nlink-lab upstream-asks report: declarative `chain_type` + `device` (Plan 180), `list_*_in` server-side filtered dumps (Plan 181), `Error::ext_ack()` accessors (Plan 182), `Display` for diff types (Plan 183), `Ipv{4,6}Route::default_route()` (Plan 184), ENOBUFS-resilient `Connection<Nftables>::{into,subscribe_all}_events_with_resync` (Plan 185). `events_with_resync` is now lifetime-generic; existing `'static` callers keep working unchanged. |
| [`0.18.0-to-0.19.0`](0.18.0-to-0.19.0.md) | **Mostly breaking** (concurrency + wire-format correctness). Headline: F1 — `Connection<P>` is now safe under shared `Arc<Connection>` use; the cost is `events()` / `into_events()` / `*_with_resync` constructors / `facade::watch::*` are now `async` (add `.await`), and `subscribe()` / `subscribe_all()` / `subscribe_group()` flipped `&mut self` → `&self` (drop `mut` from `Connection` bindings). Wire-format corrections: nftables `NFT_JUMP` / `NFT_GOTO` constants (every `Verdict::Jump` rule pre-0.19 was silently `NFT_BREAK`), `Hook::Ingress` split into `NetdevIngress` (hook 0) + `InetIngress` (hook 5) + new `NetdevEgress`, `DpllPin::phase_offset` widened to `Option<i64>`, XFRM struct sizes corrected. `ApplyOptions::with_purge` removed (was silently non-functional). Five new builder setters on `RouteMessageBuilder` + six on `NeighborMessageBuilder` close write-parse asymmetries (typed VXLAN FDB programming now works end-to-end). Build-time `sizeof(struct …)` CI gate prevents future drift. |
| [`0.20.0-to-0.21.0`](0.20.0-to-0.21.0.md) | **Breaking — closes the 0.20.1 deprecations.** `DpllPin::fractional_frequency_offset_ppt` widened `i32 → i64` (SyncE 8-byte sint no longer fails parse). Raw-`u8` route-rule API gone: `flush_rules` / `get_rules_for_family` / `del_rule_by_priority` take `AddressFamily`. `QdiscBuilder::loss(f64)` gone — use `.loss_pct(Percent)`; 5 new netem parity setters on the declarative path. `Verdict::Jump(String)` / `Verdict::Goto(String)` gone — use `JumpTo(ChainName)` / `GotoTo(ChainName)`. `RuleBuilder::jump(&str)` / `.goto(&str)` reworked: takes `ChainName` (infallible) or use new `try_jump(&str) -> Result<Self>` / `try_goto`. `RuleMessage` / `NsIdMessage` fields flipped to `pub(crate)` + `#[non_exhaustive]`; other 4 `*Message` types just gain `#[non_exhaustive]`. Sibling parsed-result types (`BridgeVlanEntry`, `FdbEntry`, `MplsRoute`, `Nexthop`, `NexthopGroupMember`) get the same accessor + `#[non_exhaustive]` treatment. New CI gates: `audit-message-accessor-convention`, `audit-recipe-drift`, `doctest-nlink`. |
| [`0.21.0-to-0.22.0`](0.21.0-to-0.22.0.md) | **Purely additive for the library** — `cargo-semver-checks` reports no breaking changes; bump and go. One tooling change: the eight demo binaries that built under the bare system-tool name are renamed `nlink-*` (`ip` → `nlink-ip`, …) so they can't shadow iproute2/iw/ethtool on `PATH` (package names were already `nlink-*`, so `cargo run -p nlink-ip` is unaffected). Large feature release: the #30 binary-hardening epic + the #29 library gaps + the #115 TC/ethtool/sockdiag coverage epic + validating `serde` on `NetworkConfig` (#108) + declarative `nft reconcile`/`diff` (#109). |
| [`0.22.0-to-0.23.0`](0.22.0-to-0.23.0.md) | **Large, mostly additive — small breaking surface.** Closes the #134–#137 epic. Three mechanical breaks: `Chain::new(table, name)` now returns `Result` (add `?`; nftables names are the validated `TableName`/`ChainName` newtypes — `&str` callers otherwise unchanged); the parsed `LinkStats` is read via accessors (`stats.rx_bytes()`); and `SurveyInfo`/`StationInfo`/`PhyInfo`/`Band`/`Frequency` became `#[non_exhaustive]`. Behaviour fixes (now-correct data): nftables set creation (was ERANGE), nl80211 VHT/RX-bitrate attrs + split-dump PHY reassembly, GENL command fd-desync. Headline additive: `Store` reflector watch-cache, declarative-config purge, JSON Schema (`schemars`), declarative nftables sets, opt-in dispatcher mode, XFRM monitor `EventSource`, newtype `From`/`Into` conversions. |
| [`0.23.0-to-0.24.0`](0.23.0-to-0.24.0.md) | **Depth release (sockdiag/events/nftables) — small mechanical breaking surface.** Works the 2026 roadmap pass (#170). Breaks: `ConfigDiff`/`StackDiff`/`WireguardConfigDiff` became `#[non_exhaustive]` (construct via `diff()`); `InetFilter` gained `expr`, `InetSocket` gained `cc_info` (add `..Default::default()` to literals). Behaviour: `subscribe_all()` joins the rule/nexthop/nsid/MDB groups (new `NetworkEvent` variants arrive); `InetExtension::mask()` off-by-one fixed (every `with_*` extension request was shifted one over); `TcpInfo` tail fields (`bytes_sent`, `bytes_retrans`, …) now populated instead of always-0; `WireguardConfig::diff` reports absent devices in `devices_to_add` instead of erroring; XFRM dumps stop spamming the kernel log. Headline additive: `SocketOwnerMap`/`CgroupPathMap` attribution, `SocketRateTracker`, full `INET_DIAG_BC` compiler (kernel-side ss expressions), `CcInfo` (BBR/DCTCP/vegas), `RuleExpr` decoding + `RuleInfo::counter()`, `del_*_if_exists`, `RateLimiter::reconcile`, `ensure_devices` WG bootstrap, `NamespaceSpec` facade variants. |
| [`0.24.0-to-0.25.0`](0.24.0-to-0.25.0.md) | **Bug-fix release — read the silent-behaviour-change section.** Breaks nothing at compile time and several things at runtime, because the old behaviour was wrong: the `bps` rate suffixes meant bits and now mean **bytes** (8x); a bare number in a time slot meant seconds and now means **microseconds** (`tc(8)`'s unit); HTB/TBF/police bursts were written in the wrong units (off by 15.625–125x, and `police` with a rate could not install at all); `NftablesConfig::apply` no longer deletes undeclared tables (purge is opt-in — it used to destroy Docker's and firewalld's rulesets); rules install in declaration order (`NLM_F_APPEND` was never set, so first-match-wins policies were inverted). Stricter: `FilterExpr::parse` consumes its whole input, negative rates error instead of saturating to 0. |
| [`0.25.0-to-0.26.0`](0.25.0-to-0.26.0.md) | **Bug-fix release, larger than 0.25.0 — read section 1.** The TC shaping recipes did not shape: three separate HTB `defcls` bugs sent every packet through `HTB_DIRECT`, unshaped, silently, and `limit_port` installed a **match-all** filter because `cls_flower` discards L4 keys without an ethertype. Dumps: a failed dump returned `Ok` with a short list (`NLMSG_DONE` carries the result code and nothing read it), `NLM_F_DUMP_INTR` was checked in four loops out of nine, and class/filter dumps were **always empty** (they asked for ifindex 0). Units: `LinkRates::total_bps` was 8x low, `min_bytes_for_rate` gated on a packet count (~1500x late), MPTCP ports were byte-swapped. Compile breaks: `TcHandle::CLSACT` changes value, `Mptcp*Builder::dev` and the `tuntap-async` feature are removed, `LinkRates::{rx_bps,tx_bps}` become methods. And `has_module()` stops skipping your tests — which is why the list is this long. |
| [`0.26.0-to-0.27.0`](0.26.0-to-0.27.0.md) | **Declarative-configuration release — most of it needed a *second* `apply()` to show itself.** Two compile breaks, both in `QdiscBuilder`: `tbf` takes `Rate`/`Bytes` instead of a bare `u64` that meant bytes per second (`tbf(100_000_000, …)` shaped at 800 Mbit/s), and `DeclaredQdiscType::{Netem,Tbf}` became `#[non_exhaustive]` (add `..` to a destructuring match). Silent behaviour: **purge now reaches every table the config declares into**, not just main — a VRF route that left your config and survived 0.26.0 will be removed, so dry-run the first reconcile; a declared qdisc is no longer replaced on every reconcile (byte-comparing `TCA_OPTIONS` the kernel never echoes back — steady-state `changes_made` is 0 now, statistics survive); `Stack` creates WireGuard links **and brings them up** before the network layer, and `ensure_devices` re-raises a device downed by hand; a stale `ip netns` marker is `NamespaceNotFound` rather than `EINVAL` from `setns`; `NamespaceSpec::Path` gets the `/etc/netns` overlay it documented away, and `spawn_*_with_etc` works inside containers again. Deprecated: `DsmarkConfig`/`AtmConfig` (Linux 6.8 retired both qdiscs). Additive: `apply_reconcile_with_options`, `purge_tables`, `del_route_if_exists`, `Stack::{apply,diff}_in_with`, declarative netem parity with `NetemConfig`, `list_live()`, `has_options()`. |
| [`0.27.0-to-0.28.0`](0.27.0-to-0.28.0.md) | **Small — the declarative layer described things it could not do.** One compile break: `DeclaredQdiscType::{FqCodel, Sfq}` gained fields (add `..` to a destructuring match). `QdiscBuilder` gains setters for fq_codel, sfq, prio and tbf; a declared `masquerade` rule stops diffing as changed on every run (#362); sfq parameter edits work. |
| [`0.28.0-to-0.29.0`](0.28.0-to-0.29.0.md) | **netem release.** One compile break: `NetemConfig` gained `loss_model` (the Gilbert-Elliott and 4-state models can now be written, #368). Behaviour: a netem replace sets the whole state instead of keeping what it was not sent (#370); `requires_recreation_for` answers `true` only for slot/ECN; correlation documented as what it is (#369). |
| [`0.29.0-to-0.30.0`](0.29.0-to-0.30.0.md) | **Breaking nftables reshape, ipset parity, and convergence fixes everywhere.** Compile breaks are mechanical: `Expr` payload structs, `#[non_exhaustive]` on `RuleExpr` variants and `SetInfo`/`Table`/`Flowtable`, private `SetElement` fields with element calls taking the `Set`, `SetFlags`, `RuleInfo::{key, comment_text}`, typed `NftablesDiff` collections. Behaviour: declared rule order is enforced, unkeyed rules converge, `Rule::comment` is verbatim, dynamic/timeout sets keep their runtime elements; outside nftables, a TBF needs a limit, a JSON link without `state` keeps its state, a link whose kind parameters cannot change in place is recreated (or refused, when that would destroy undeclared state — addresses, routes, FDB entries, neighbours, nexthops), flower filters refuse keys the kernel would ignore instead of installing a match-all, `nlink-ip link add` refuses options it cannot apply, and several declared changes that were ignored now apply. New: interval, concatenated and timeout sets, `dynset`, maps and verdict maps, named counters/quotas/limits. |
| [`0.30.0-to-0.31.0`](0.30.0-to-0.31.0.md) | **The nlink-lab issue run (#534): bug fixes first, so read the behaviour-change section.** Compile breaks are small and mechanical: `ParsedExtAck` gains fields and `#[non_exhaustive]` (#507); `FqCodelConfig::ecn` is `Option<bool>` (#488); `DeclaredQdiscType::Prio` gains `priomap` (#487); `TcStatsRateEst` and `TcMessage::{bps, pps}` are `u64` (#489); `StackApplyReport` gains `dry_run` (#501) and `DiagnosticsConfig` `warn_no_default_route` (#509); bond `xmit_hash_policy` is typed (#476). A link declared without a master leaves it alone; `nomaster()` releases it (#462). Behaviour: nftables apply order, kept references and batch errors; `replace_qdisc` looks at the slot; purge identity, re-prefixing and route ownership in `NetworkConfig`; event streams that resync, survive large frames and end with their namespace; `RateLimiter` touching only what it owns; sub-second durations that round up; names and VLAN ids validated as the kernel does. |
| [`0.31.0-to-0.32.0`](0.31.0-to-0.32.0.md) | **The redesign release (#534): many compile breaks, mostly mechanical — read the behaviour section too.** Namespaces: every `*_in` takes `impl Into<NetnsTarget>` (`Connection::new_in`), and file descriptors are `impl AsFd` (#532). Errors: `Error` is a struct whose variants are `ErrorDetail` (#526), and the not-found details are one `NotFound { object }` (#718). Declarative: `DiffOptions` is `PlanOptions`, `ApplyOptions` is a plan plus an execution, and `Stack` plans then applies (#519); `DeclaredQdiscType` is `QdiscSpec` (#515); one `ReconcileOptions`/`ReconcileReport` (#532); `LinkRecreate::blocked_by` is `Vec<Blocker>` (#513). TC: typed units, `Packets` for packet counts (#643), typed filter protocols and priorities, and more fields on several qdisc configs. `full` drops `lab`, nlink stops enabling tokio's `full`, and the MSRV is 1.88. Behaviour: an error from a namespace connection ends in `[netns …]` (#718); tc(8) lines read as tc reads them (#817, #819, #831); bridge and netdev address matches start matching (#708). |
| [`0.32.0-to-0.33.0`](0.32.0-to-0.33.0.md) | **The stream-marker release (#889) and the typed nftables model (#708) — read the behaviour section.** Compile breaks: `del_conntrack_by_id` is removed, because it flushed the whole table; delete the dumped entry with `del_conntrack_entry` (#878). `ConntrackEntry` gains `family` and `zone` and is `#[non_exhaustive]` (#883). `Ipv4Route::new` / `Ipv6Route::new` and `del_route_v4` / `del_route_v6` (and their `_if_exists` forms) take `Ipv4Addr` / `Ipv6Addr` instead of a string (#881). nftables: `NftablesDiff` is `changes: Vec<NftChange>` of `Change<T>` plus `blocked: Vec<Blocked>`, and its 23 per-kind lists are private; `DeclaredRule::exprs()` returns `Result<Vec<Expr>>`; a chain's JSON is a `kind`. Deprecated: the chain setters, for `BaseChain`. Behaviour: `del_conntrack` refuses a builder with no tuple; `flush_conntrack()` / `flush_conntrack_v6()` flush only their family, and `flush_conntrack_all()` flushes both (#880); the nftables diff compares every base chain's type and priority, counts a recreate once, prints rules as `nft -s list` does, and refuses up front a recreate a hand-added rule depends on. |
| [`0.33.0-to-0.34.0`](0.33.0-to-0.34.0.md) | **The pre-release review's fixes (#1019) — in progress.** |

> **Upgrading from 0.13.0 to 0.15.0?** 0.14.0 was never
> published as its own release — its work merged into the 0.15.0
> ship. Read **both** files in order: `0.13.0-to-0.14.0.md`
> covers the additive surface (new typed-units `parse_params`,
> reconcile pattern, ctnetlink, `MacsecLink`); then
> `0.14.0-to-0.15.0.md` covers the legacy deletion that closes
> the arc.

## Authoring

When cutting a new release:

1. Read the `[Unreleased]` section of `CHANGELOG.md` since the
   previous release.
2. Create `<previous>-to-<new>.md` from the template-ish shape of
   the existing guides (Removals → Behaviour changes → New
   deprecations → Notable additive → Worked examples).
3. Add a row to the index table above.
4. Cross-link from the release's CHANGELOG entry.

The CHANGELOG is the source of truth for *what* changed; the
migration guide is the source of truth for *how to upgrade*.
Don't duplicate; link.
