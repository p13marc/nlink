//! Regression tests for the filter and action findings of the 2026-12-12
//! pre-release review (#1019).
//!
//! Each test states what should hold; the assertion a known bug breaks is a
//! `known_bug!` naming its issue. Where the finding is "differs from tc",
//! tc installs the same words in the test and its answer is the expectation.

use nlink::netlink::Connection;
use nlink::netlink::Route;
use nlink::netlink::action::{ActionConfig, ActionList, GactAction, PeditAction, VlanAction};
use nlink::netlink::filter::{FlowerFilter, MatchallFilter};
use nlink::{EthProto, FilterPriority, TcHandle};

use crate::common::TestNamespace;
use crate::common::known_bug::said;

fn h(major: u16, minor: u16) -> TcHandle {
    TcHandle::new(major, minor)
}

/// A namespace with a dummy `d1`, up.
fn one_dummy(name: &str) -> nlink::Result<(TestNamespace, Connection<Route>)> {
    let ns = TestNamespace::new(name)?;
    ns.exec("ip", &["link", "add", "d1", "type", "dummy"])?;
    ns.exec("ip", &["link", "set", "d1", "up"])?;
    let conn = ns.connection()?;
    Ok((ns, conn))
}

/// Run `tc` with each argument list in turn.
fn tc_all(ns: &TestNamespace, commands: &[&[&str]]) -> nlink::Result<()> {
    for args in commands {
        ns.exec("tc", args)?;
    }
    Ok(())
}

/// `tc -d actions ls action <kind>`.
fn actions(ns: &TestNamespace, kind: &str) -> String {
    ns.exec("tc", &["-d", "actions", "ls", "action", kind])
        .unwrap_or_else(|e| panic!("tc actions ls action {kind}: {e}"))
}

/// The word after `key` in `text`.
fn word_after(text: &str, key: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    words.find(|w| *w == key)?;
    words.next().map(str::to_string)
}

/// The filters `tc filter show dev d1 <where>` lists: its lines that carry
/// a handle. (A line without one is the kind's header for a priority.)
fn filters(ns: &TestNamespace, at: &[&str]) -> Vec<String> {
    let mut args = vec!["filter", "show", "dev", "d1"];
    args.extend_from_slice(at);
    let out = ns.exec("tc", &args).expect("tc filter show");
    out.lines()
        .filter(|l| l.starts_with("filter") && l.contains(" handle "))
        .map(str::to_string)
        .collect()
}

/// A namespace with a dummy `d1` that has a clsact qdisc.
fn clsact_dummy(name: &str) -> nlink::Result<(TestNamespace, Connection<Route>)> {
    let (ns, conn) = one_dummy(name)?;
    ns.exec("tc", &["qdisc", "add", "dev", "d1", "clsact"])?;
    Ok((ns, conn))
}

/// `tc -d filter show dev d1 ingress`.
fn ingress_filters(ns: &TestNamespace) -> String {
    ns.exec("tc", &["-d", "filter", "show", "dev", "d1", "ingress"])
        .expect("tc filter show")
}

/// Install `words` as a `kind` action through tc, read `read` of it, remove
/// it; then the same for `action` through nlink. Returns (tc's, nlink's add
/// result, nlink's).
///
/// The action hangs off a matchall filter: a standalone one
/// (`tc actions add`) needs root in the initial user namespace, which the
/// CI lane does not have.
async fn action_by_tc_and_nlink<T>(
    ns: &TestNamespace,
    conn: &Connection<Route>,
    kind: &str,
    words: &[&str],
    action: impl ActionConfig + Clone + std::fmt::Debug + 'static,
    read: impl Fn(&str) -> T,
) -> nlink::Result<(T, nlink::Result<()>, T)> {
    let mut tc_args = vec![
        "filter", "add", "dev", "d1", "ingress", "prio", "1", "matchall", "action", kind,
    ];
    tc_args.extend_from_slice(words);
    ns.exec("tc", &tc_args)?;
    let by_tc = read(&ingress_filters(ns));
    ns.exec("tc", &["filter", "del", "dev", "d1", "ingress"])?;

    let added = conn
        .add_filter_full(
            "d1",
            TcHandle::CLSACT_INGRESS,
            None,
            EthProto::ALL,
            FilterPriority::new(1),
            MatchallFilter::new().actions(ActionList::new().with(action)),
        )
        .await;
    let by_nlink = read(&ingress_filters(ns));
    ns.exec("tc", &["filter", "del", "dev", "d1", "ingress"])?;
    Ok((by_tc, added, by_nlink))
}

/// #960: gact's `random netrand <verdict> <n>` is "one packet in n" to the
/// kernel, and tc sends the number as typed. nlink scaled it as a
/// percentage of 65535.
#[tokio::test]
async fn a_gact_netrand_value_is_the_one_tc_sends() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_gact");
    let (ns, conn) = clsact_dummy("rg-gact")?;
    let words = ["pass", "random", "netrand", "drop", "25"];

    let (by_tc, added, by_nlink) = action_by_tc_and_nlink(
        &ns,
        &conn,
        "gact",
        &words,
        GactAction::parse_params(&words)?,
        |text| word_after(text, "val"),
    )
    .await?;

    assert!(by_tc.is_some(), "tc reports the action's `val`");
    added?;
    assert!(
        by_nlink == by_tc,
        "`gact pass random netrand drop 25` has tc's value (tc {by_tc:?}, nlink {by_nlink:?})"
    );
    // The builder says the same thing: one packet in 25.
    let (_, added, by_builder) = action_by_tc_and_nlink(
        &ns,
        &conn,
        "gact",
        &words,
        GactAction::pass().random_drop_one_in(25),
        |text| word_after(text, "val"),
    )
    .await?;
    added?;
    assert_eq!(by_builder, by_tc, "`random_drop_one_in(25)` is tc's `netrand drop 25`");
    Ok(())
}

/// #962: a pedit `munge` writes the keys tc writes. The field width was
/// skipped, `retain` was sent as the keep-mask where it names the bits to
/// write, and a source MAC was written at offsets the kernel refuses.
#[tokio::test]
async fn pedit_munge_writes_the_keys_tc_writes() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_pedit");
    let (ns, conn) = clsact_dummy("rg-pedit")?;
    let keys = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| l.contains("key #"))
            .filter_map(|l| l.split_once(" at "))
            .map(|(_, key)| key.trim().to_string())
            .collect()
    };
    let lines: [&[&str]; 6] = [
        &["munge", "offset", "8", "u8", "set", "5"],
        &["munge", "offset", "1", "u8", "set", "0xb8", "retain", "0xfc"],
        &["munge", "offset", "2", "u16", "set", "1500"],
        &["ex", "munge", "offset", "8", "u8", "add", "0xff"],
        &[
            "munge",
            "offset",
            "0",
            "u32",
            "set",
            "0x00b80000",
            "retain",
            "0x00fc0000",
        ],
        &["ex", "munge", "eth", "src", "set", "02:00:00:00:00:09"],
    ];
    for words in lines {
        let line = words.join(" ");
        let action = PeditAction::parse_params(words)?;
        let (by_tc, added, by_nlink) =
            action_by_tc_and_nlink(&ns, &conn, "pedit", words, action, keys).await?;
        assert!(!by_tc.is_empty(), "tc lists the keys of `pedit {line}`");
        assert!(
            added.is_ok() && by_nlink == by_tc,
            "`pedit {line}` has tc's keys (tc {by_tc:?}; nlink {}, {by_nlink:?})",
            said(&added)
        );
    }
    Ok(())
}

/// #962, on the wire: what a pedit line writes is what the far end sees.
/// The key dump above agrees with tc; this is the packet. The width-less
/// write set the protocol byte to 0 along with the TTL, and a `retain`
/// wrote every bit but the ones named.
#[tokio::test]
async fn a_pedit_edit_arrives_as_written() -> nlink::Result<()> {
    use crate::common::topo::NsPair;
    use crate::common::traffic::send_udp;
    require_root!();
    nlink::require_modules!("veth", "sch_ingress", "cls_flower", "act_pedit", "act_gact");
    let pair = NsPair::new("rg-peditwire", 96).await?;
    pair.a.exec("tc", &["qdisc", "add", "dev", pair.a_if, "clsact"])?;
    pair.b.exec("tc", &["qdisc", "add", "dev", pair.b_if, "clsact"])?;
    let conn = pair.a.connection()?;

    // (the edit on a's egress, what b's ingress then matches)
    let rows: [(&[&str], &[&str]); 3] = [
        (&["munge", "offset", "8", "u8", "set", "5"], &["ip_ttl", "5"]),
        (
            &["munge", "offset", "1", "u8", "set", "0xb8", "retain", "0xfc"],
            &["ip_tos", "0xb8/0xfc"],
        ),
        (
            &["ex", "munge", "eth", "src", "set", "02:00:00:00:00:09"],
            &["src_mac", "02:00:00:00:00:09"],
        ),
    ];
    for (edit, seen_as) in rows {
        let line = edit.join(" ");
        let udp_to_9 = FlowerFilter::new()
            .priority(FilterPriority::new(1))
            .protocol(EthProto::IP)
            .ip_proto_udp()
            .dst_port(9)
            .actions(ActionList::new().with(PeditAction::parse_params(edit)?));
        conn.add_filter(pair.a_if, TcHandle::CLSACT_EGRESS, udp_to_9).await?;
        // Still UDP to port 9, and edited: the rest of the header is whole.
        let mut counter = vec![
            "filter", "add", "dev", pair.b_if, "ingress", "prio", "1", "protocol", "ip", "flower",
            "ip_proto", "udp", "dst_port", "9",
        ];
        counter.extend_from_slice(seen_as);
        counter.extend_from_slice(&["action", "pass"]);
        pair.b.exec("tc", &counter)?;

        assert_eq!(send_udp(&pair.a, &[(pair.b_addr, 9)], 5), 5, "five datagrams leave a");

        let stats = pair.b.exec("tc", &["-s", "filter", "show", "dev", pair.b_if, "ingress"])?;
        let arrived = word_after(&stats, "bytes").and_then(|n| n.parse::<u32>().ok());
        assert_eq!(
            arrived,
            Some(5),
            "`pedit {line}`: all five datagrams arrive as UDP to port 9 with {seen_as:?}\n{stats}"
        );
        pair.a.exec("tc", &["filter", "del", "dev", pair.a_if, "egress"])?;
        pair.b.exec("tc", &["filter", "del", "dev", pair.b_if, "ingress"])?;
    }
    Ok(())
}

/// #967: a dumped action's index is the one tc lists. The index was read
/// from the first option attribute, which is not the parms struct for ct,
/// for pedit with extended keys, or for ctinfo.
#[tokio::test]
async fn a_dumped_action_has_the_index_tc_lists() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!(
        "dummy", "sch_ingress", "cls_matchall", "act_ct", "act_pedit", "act_ctinfo", "act_gact", "act_vlan"
    );
    let (ns, conn) = clsact_dummy("rg-actindex")?;
    let rows: [(&str, &[&str], u32); 6] = [
        ("ct", &["commit"], 7),
        ("pedit", &["ex", "munge", "ip", "ttl", "set", "5"], 8),
        ("pedit", &["munge", "offset", "8", "u8", "set", "5"], 9),
        ("ctinfo", &["cpmark", "zone", "1"], 10),
        ("gact", &["drop"], 11),
        ("vlan", &["pop"], 12),
    ];
    // Every action stays installed, each on a filter of its own.
    for (prio, (kind, words, index)) in rows.iter().enumerate() {
        let (prio, index) = ((prio + 1).to_string(), index.to_string());
        let mut args = vec![
            "filter", "add", "dev", "d1", "ingress", "prio", &prio, "matchall", "action", kind,
        ];
        args.extend_from_slice(words);
        args.extend_from_slice(&["index", &index]);
        ns.exec("tc", &args)?;
    }
    for kind in ["ct", "pedit", "ctinfo", "gact", "vlan"] {
        let mut wanted: Vec<u32> = rows.iter().filter(|r| r.0 == kind).map(|r| r.2).collect();
        wanted.sort_unstable();
        let listing = actions(&ns, kind);
        let mut words = listing.split_whitespace();
        let mut by_tc = Vec::new();
        while words.any(|w| w == "index") {
            by_tc.extend(words.next().and_then(|i| i.parse::<u32>().ok()));
        }
        by_tc.sort_unstable();
        assert_eq!(by_tc, wanted, "tc lists the {kind} actions at the indexes they were given");

        let mut by_nlink: Vec<u32> = conn.dump_actions(kind).await?.iter().map(|a| a.index).collect();
        by_nlink.sort_unstable();

        assert!(
            by_nlink == by_tc,
            "the dumped {kind} actions have tc's indexes (tc {by_tc:?}, nlink {by_nlink:?})"
        );
    }
    Ok(())
}

/// #964: `vlan push` or `modify` without an id is an error, not a panic.
#[test]
fn a_vlan_push_without_an_id_is_refused() {
    let lines: [&[&str]; 3] = [
        &["push"],
        &["push", "priority", "3"],
        &["modify", "protocol", "802.1ad"],
    ];
    let mut wrong = Vec::new();
    for words in lines {
        let parsed = std::panic::catch_unwind(|| VlanAction::parse_params(words).map(|_| ()));
        match parsed {
            Ok(Err(_)) => {}
            Ok(Ok(())) => wrong.push(format!("`{}` was accepted", words.join(" "))),
            Err(_) => wrong.push(format!("`{}` panicked", words.join(" "))),
        }
    }
    assert!(
        wrong.is_empty(),
        "every vlan line without an id is refused ({})",
        wrong.join(", ")
    );
    let err = VlanAction::parse_params(&["push", "priority", "3"]).unwrap_err();
    assert!(err.to_string().contains("vlan: push requires `id <vid>`"), "{err}");
}

/// #961: `flush_filters` removes the filters of every chain on its parent,
/// and only of that parent. A delete with no `TCA_CHAIN` looks in chain 0,
/// and the flush swallowed the "not found" for the others.
#[tokio::test]
async fn flush_filters_removes_the_filters_of_every_chain() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "sch_htb", "cls_matchall", "act_gact");
    let (ns, conn) = one_dummy("rg-flushchain")?;
    tc_all(
        &ns,
        &[
            &["qdisc", "add", "dev", "d1", "clsact"],
            &[
                "filter", "add", "dev", "d1", "ingress", "chain", "5", "prio", "5", "matchall",
                "action", "drop",
            ],
            &[
                "filter", "add", "dev", "d1", "ingress", "prio", "6", "matchall", "action", "drop",
            ],
            &[
                "filter", "add", "dev", "d1", "egress", "prio", "7", "matchall", "action", "drop",
            ],
        ],
    )?;
    assert_eq!(
        filters(&ns, &["ingress"]).len(),
        2,
        "both ingress filters are seeded"
    );

    conn.flush_filters("d1", TcHandle::CLSACT_INGRESS).await?;

    assert_eq!(
        filters(&ns, &["egress"]).len(),
        1,
        "the egress filter is not what the flush named"
    );
    let left = filters(&ns, &["ingress"]);
    assert!(
        left.is_empty(),
        "no filter is left on ingress after the flush (left: {left:?})"
    );

    // A parent with nothing on it, and one that is not there, are `Ok`.
    conn.flush_filters("d1", TcHandle::CLSACT_INGRESS).await?;
    conn.flush_filters("d1", h(7, 0)).await?;

    // The root qdisc's filters, by its handle and as `ROOT`; and a class's,
    // which the interface-wide list does not reach.
    tc_all(
        &ns,
        &[
            &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"],
            &["class", "add", "dev", "d1", "parent", "1:", "classid", "1:10", "htb", "rate", "1mbit"],
            &["filter", "add", "dev", "d1", "parent", "1:", "prio", "1", "matchall", "classid", "1:10"],
            &[
                "filter", "add", "dev", "d1", "parent", "1:", "chain", "3", "prio", "2", "matchall",
                "action", "drop",
            ],
            &["filter", "add", "dev", "d1", "parent", "1:10", "prio", "1", "matchall", "action", "drop"],
        ],
    )?;
    assert_eq!(filters(&ns, &["parent", "1:"]).len(), 2, "two filters at the root qdisc");
    assert_eq!(
        conn.get_filters_by_parent("d1", TcHandle::ROOT).await?.len(),
        2,
        "and `ROOT` names the root qdisc"
    );

    conn.flush_filters("d1", h(1, 0x10)).await?;
    assert!(filters(&ns, &["parent", "1:10"]).is_empty(), "the class's filter is gone");
    assert_eq!(filters(&ns, &["parent", "1:"]).len(), 2, "the root qdisc's are not");

    conn.flush_filters("d1", TcHandle::ROOT).await?;
    let left = filters(&ns, &["parent", "1:"]);
    assert!(left.is_empty(), "no filter is left at the root qdisc (left: {left:?})");
    assert_eq!(filters(&ns, &["egress"]).len(), 1, "the egress filter is still there");
    Ok(())
}

/// #963: a `replace_filter` that names no handle replaces the filter at its
/// priority. With `tcm_handle` 0 the kernel found nothing to replace and
/// took the request for a create.
#[tokio::test]
async fn a_replace_filter_without_a_handle_replaces_the_filter() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_flower");
    let (ns, conn) = one_dummy("rg-replacefilter")?;
    tc_all(
        &ns,
        &[
            &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"],
            &[
                "class", "add", "dev", "d1", "parent", "1:", "classid", "1:10", "htb", "rate",
                "1mbit",
            ],
            &[
                "class", "add", "dev", "d1", "parent", "1:", "classid", "1:20", "htb", "rate",
                "1mbit",
            ],
        ],
    )?;
    let flower = |class: u16| {
        FlowerFilter::new()
            .priority(FilterPriority::new(200))
            .protocol(EthProto::IP)
            .classid(h(1, class))
    };
    conn.add_filter("d1", h(1, 0), flower(0x10)).await?;
    let before = filters(&ns, &["parent", "1:"]);
    assert!(
        before.len() == 1 && before[0].contains("1:10"),
        "one flower filter, to 1:10: {before:?}"
    );

    let replaced = conn.replace_filter("d1", h(1, 0), flower(0x20)).await;

    let after = filters(&ns, &["parent", "1:"]);
    assert!(
        replaced.is_ok() && after.len() == 1 && after[0].contains("1:20"),
        "the replace leaves one filter, to 1:20 (got {}; filters: {after:?})",
        said(&replaced)
    );

    // A change without a handle finds the same filter, by index too.
    conn.change_filter("d1", h(1, 0), EthProto::IP, FilterPriority::new(200), flower(0x10))
        .await?;
    let after = filters(&ns, &["parent", "1:"]);
    assert!(after.len() == 1 && after[0].contains("1:10"), "the change leaves one filter, to 1:10: {after:?}");
    let d1 = conn.get_link_by_name("d1").await?.expect("d1 exists").ifindex();
    conn.replace_filter_by_index(d1, h(1, 0), flower(0x20)).await?;
    conn.change_filter_by_index(d1, h(1, 0), EthProto::IP, FilterPriority::new(200), flower(0x10))
        .await?;
    let after = filters(&ns, &["parent", "1:"]);
    assert!(after.len() == 1 && after[0].contains("1:10"), "and by index: {after:?}");

    // With nothing at the priority a replace creates and a change fails.
    let other = || flower(0x20).priority(FilterPriority::new(300));
    let missing = conn
        .change_filter("d1", h(1, 0), EthProto::IP, FilterPriority::new(300), other())
        .await;
    assert!(missing.as_ref().is_err_and(|e| e.is_not_found()), "a change of nothing is not found: {}", said(&missing));
    conn.replace_filter("d1", h(1, 0), other()).await?;
    assert_eq!(filters(&ns, &["parent", "1:"]).len(), 2, "the replace created the second filter");

    // A filter in another chain at the same priority is another filter.
    conn.add_filter("d1", h(1, 0), flower(0x20).chain(4)).await?;
    conn.replace_filter("d1", h(1, 0), flower(0x20)).await?;
    let after = filters(&ns, &["parent", "1:"]);
    assert_eq!(after.len(), 3, "chain 0's filter is replaced, chain 4's stays: {after:?}");

    // Two filters at one priority: which is meant cannot be told.
    ns.exec(
        "tc",
        &[
            "filter", "add", "dev", "d1", "parent", "1:", "prio", "200", "protocol", "ip", "flower",
            "ip_proto", "udp", "classid", "1:10",
        ],
    )?;
    let two = conn.replace_filter("d1", h(1, 0), flower(0x20)).await;
    let message = two.as_ref().err().map(ToString::to_string).unwrap_or_default();
    assert!(
        message.contains("2 flower filters at priority 200") && message.contains("replace_filter_full"),
        "a replace with two candidates is refused, naming the way out: {}",
        said(&two)
    );
    assert_eq!(filters(&ns, &["parent", "1:"]).len(), 4, "and nothing changed");
    Ok(())
}

/// #963 for u32: its hash table is dumped beside its filters and is not
/// one of them, so a u32 at a priority is still "the one filter there".
#[tokio::test]
async fn a_replace_filter_without_a_handle_replaces_a_u32() -> nlink::Result<()> {
    use nlink::netlink::filter::U32Filter;
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_u32");
    let (ns, conn) = one_dummy("rg-replaceu32")?;
    tc_all(
        &ns,
        &[
            &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"],
            &["class", "add", "dev", "d1", "parent", "1:", "classid", "1:10", "htb", "rate", "1mbit"],
            &["class", "add", "dev", "d1", "parent", "1:", "classid", "1:20", "htb", "rate", "1mbit"],
        ],
    )?;
    let u32_to = |class: u16| {
        U32Filter::new()
            .priority(FilterPriority::new(100))
            .protocol(EthProto::IP)
            .match_dst_port(80)
            .classid(h(1, class))
    };
    conn.add_filter("d1", h(1, 0), u32_to(0x10)).await?;
    let flowids = |ns: &TestNamespace| -> Vec<String> {
        let out = ns.exec("tc", &["filter", "show", "dev", "d1", "parent", "1:"]).expect("tc filter show");
        out.lines().filter(|l| l.contains("flowid")).map(str::to_string).collect()
    };
    let before = flowids(&ns);
    assert!(before.len() == 1 && before[0].contains("1:10"), "one u32 filter, to 1:10: {before:?}");

    conn.replace_filter("d1", h(1, 0), u32_to(0x20)).await?;
    let after = flowids(&ns);
    assert!(after.len() == 1 && after[0].contains("1:20"), "the replace leaves one filter, to 1:20: {after:?}");

    conn.change_filter("d1", h(1, 0), EthProto::IP, FilterPriority::new(100), u32_to(0x10))
        .await?;
    let after = flowids(&ns);
    assert!(after.len() == 1 && after[0].contains("1:10"), "the change leaves one filter, to 1:10: {after:?}");
    Ok(())
}

/// #966: a filter on a classic `ingress` qdisc is listed once. The dump
/// asks three hook parents, and sch_ingress answers its one block for each.
#[tokio::test]
async fn a_filter_on_an_ingress_qdisc_is_listed_once() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "sch_prio", "cls_matchall", "act_gact");
    let (ns, conn) = one_dummy("rg-ingress3")?;
    tc_all(
        &ns,
        &[
            &["qdisc", "add", "dev", "d1", "ingress"],
            &[
                "filter", "add", "dev", "d1", "ingress", "prio", "1", "matchall", "action", "drop",
            ],
        ],
    )?;
    let by_tc = filters(&ns, &["ingress"]).len();
    assert_eq!(by_tc, 1, "tc lists the one filter");
    let d1 = conn
        .get_link_by_name("d1")
        .await?
        .expect("d1 exists")
        .ifindex();

    let listed = conn.get_filters_by_index(d1).await?;

    assert!(!listed.is_empty(), "the filter is listed");
    assert!(
        listed.len() == by_tc,
        "the device's one filter is listed once (nlink lists {}, at {:?})",
        listed.len(),
        listed.iter().map(|f| f.parent().to_string()).collect::<Vec<_>>()
    );
    assert_eq!(
        listed[0].parent(),
        TcHandle::CLSACT_INGRESS,
        "with the parent the kernel reports for the ingress hook"
    );
    assert_eq!(conn.get_filters().await?.len(), 1, "and once in the namespace's list");

    // clsact has two hooks, and a filter on each is still listed, once.
    tc_all(
        &ns,
        &[
            &["qdisc", "del", "dev", "d1", "ingress"],
            &["qdisc", "add", "dev", "d1", "clsact"],
            &[
                "filter", "add", "dev", "d1", "ingress", "prio", "1", "matchall", "action", "drop",
            ],
            &[
                "filter", "add", "dev", "d1", "egress", "prio", "1", "matchall", "action", "drop",
            ],
            &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "prio"],
            &[
                "filter", "add", "dev", "d1", "parent", "1:", "prio", "1", "matchall", "action", "drop",
            ],
        ],
    )?;
    let mut parents: Vec<TcHandle> = conn.get_filters_by_index(d1).await?.iter().map(|f| f.parent()).collect();
    parents.sort_by_key(|p| p.as_raw());
    assert_eq!(
        parents,
        [h(1, 0), TcHandle::CLSACT_INGRESS, TcHandle::CLSACT_EGRESS],
        "one filter at the root qdisc and one at each clsact hook"
    );
    Ok(())
}

/// #965: a declared filter with `skip_hw` converges. The comparison was
/// byte for byte over the flags attribute, and a dump adds a status bit
/// to it (`not_in_hw`): the filter was deleted and added on every apply.
#[tokio::test]
async fn a_declared_filter_with_skip_hw_converges() -> nlink::Result<()> {
    use nlink::netlink::config::NetworkConfig;
    use nlink::netlink::filter::U32Filter;
    use nlink::netlink::tc::HtbClassConfig;
    use nlink::Rate;

    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_flower", "cls_matchall", "cls_u32");

    fn tree(filter: impl Into<nlink::netlink::config::FilterSpec> + Clone + Send + Sync + 'static) -> NetworkConfig {
        NetworkConfig::new()
            .link("d0", |l| l.dummy().up())
            .qdisc("d0", |q| q.htb().default_class(0x10))
            .tc("d0", move |t| {
                t.class(h(1, 0), h(1, 0x10), HtbClassConfig::new(Rate::mbit(10))).filter(
                    h(1, 0),
                    FilterPriority::new(1),
                    EthProto::IP,
                    filter.clone(),
                )
            })
    }
    // `tc` shows the flag, so the filter that converged is the one declared.
    let shows_skip_hw = |ns: &TestNamespace| -> Result<(), String> {
        let out = ns
            .exec("tc", &["filter", "show", "dev", "d0", "parent", "1:"])
            .map_err(|e| e.to_string())?;
        if out.contains("skip_hw") { Ok(()) } else { Err(format!("tc shows no skip_hw:\n{out}")) }
    };
    let flower = || FlowerFilter::new().ip_proto_udp().dst_port(53).classid(h(1, 0x10));
    let matchall = || MatchallFilter::new().classid(h(1, 0x10));
    let u32 = || U32Filter::new().match_dst_port(80).classid(h(1, 0x10));
    assert_converges(
        "rg-skiphw",
        vec![
            case("flower skip_hw", vec![tree(flower().skip_hw())]).check(shows_skip_hw),
            case("matchall skip_hw", vec![tree(matchall().skip_hw())]).check(shows_skip_hw),
            case("u32 skip_hw", vec![tree(u32().skip_hw())]).check(shows_skip_hw),
            // The flag is still compared: with it, without it, with it.
            case(
                "flower gains and loses skip_hw",
                vec![tree(flower()), tree(flower().skip_hw()), tree(flower())],
            )
            .check(move |ns| match shows_skip_hw(ns) {
                Ok(()) => Err("skip_hw is still set after the declaration dropped it".to_string()),
                Err(_) => Ok(()),
            }),
        ],
    )
    .await
}

/// #965: a declared u32 `match_mark` still converges once marked traffic
/// has gone through it. `TCA_U32_MARK` is `{ val, mask, success }`, and the
/// kernel dumps `success` as the filter's hit counter.
#[tokio::test]
async fn a_declared_u32_mark_match_converges_after_traffic() -> nlink::Result<()> {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsRawFd;

    use nlink::netlink::config::NetworkConfig;
    use nlink::netlink::filter::U32Filter;
    use nlink::netlink::tc::HtbClassConfig;
    use nlink::Rate;

    use crate::common::traffic::in_ns;
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_u32");
    let ns = TestNamespace::new("rg-u32mark")?;
    let conn = ns.connection()?;
    let cfg = NetworkConfig::new()
        .link("d0", |l| l.dummy().up())
        .address("d0", "10.97.0.1/24")
        .expect("an address")
        .qdisc("d0", |q| q.htb().default_class(0x10))
        .tc("d0", |t| {
            t.class(h(1, 0), h(1, 0x10), HtbClassConfig::new(Rate::mbit(10)))
                .class(h(1, 0), h(1, 0x20), HtbClassConfig::new(Rate::mbit(10)))
                .filter(
                    h(1, 0),
                    FilterPriority::new(1),
                    EthProto::IP,
                    U32Filter::new().match_mark(0x10, 0xff).classid(h(1, 0x20)),
                )
        });
    let applied = cfg.apply(&conn).await?;
    assert!(applied.is_success(), "{applied:?}");
    let before = cfg.diff(&conn).await?;
    assert!(before.is_empty(), "the tree converges before any traffic:\n{before}");

    // Five datagrams with the mark, out of d0.
    let sent = in_ns(&ns, || -> std::io::Result<usize> {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        let mark: libc::c_int = 0x10;
        // SAFETY: a valid fd and a c_int option of its size.
        let rc = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sent = 0;
        for _ in 0..5 {
            sent += usize::from(s.send_to(b"nlink", (Ipv4Addr::new(10, 97, 0, 9), 9)).is_ok());
        }
        Ok(sent)
    })
    .map_err(nlink::Error::from)?;
    assert_eq!(sent, 5, "five marked datagrams leave");
    // The filter saw them: they are in the class it names.
    let stats = ns.exec("tc", &["-s", "class", "show", "dev", "d0", "classid", "1:20"])?;
    let through = word_after(&stats, "bytes").and_then(|n| n.parse::<u32>().ok());
    assert_eq!(through, Some(5), "the marked datagrams went through class 1:20:\n{stats}");

    let after = cfg.diff(&conn).await?;
    assert!(after.is_empty(), "the tree still converges after marked traffic:\n{after}");
    let again = cfg.apply(&conn).await?;
    assert_eq!(again.changes_made, 0, "and a second apply changes nothing: {again:?}");
    Ok(())
}

