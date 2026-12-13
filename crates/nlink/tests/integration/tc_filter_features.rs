//! The TC filter and action features of the pre-release review (#1019):
//! action indexes (#1003), actions on u32, basic, fw and bpf filters
//! (#1004), one filter by its handle and a flush the kernel does (#1005),
//! tc's CONTROL words and police packet rates (#1006), flower port masks
//! and `enc_src_port` (#1007).

use nlink::netlink::Connection;
use nlink::netlink::Route;
use nlink::netlink::action::{ActionConfig, ActionList, GactAction};
use nlink::netlink::filter::MatchallFilter;
use nlink::{EthProto, FilterPriority, TcHandle};

use crate::common::TestNamespace;

/// A namespace with a dummy `d1`, up, with a clsact qdisc.
fn clsact_dummy(name: &str) -> nlink::Result<(TestNamespace, Connection<Route>)> {
    let ns = TestNamespace::new(name)?;
    ns.exec("ip", &["link", "add", "d1", "type", "dummy"])?;
    ns.exec("ip", &["link", "set", "d1", "up"])?;
    ns.exec("tc", &["qdisc", "add", "dev", "d1", "clsact"])?;
    let conn = ns.connection()?;
    Ok((ns, conn))
}

/// `tc -j <args>`, parsed.
fn tc_json(ns: &TestNamespace, args: &[&str]) -> serde_json::Value {
    let mut all = vec!["-j"];
    all.extend_from_slice(args);
    let out = ns.exec("tc", &all).unwrap_or_else(|e| panic!("tc {args:?}: {e}"));
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("tc {args:?} is not JSON ({e}): {out}"))
}

/// The actions of `kind`, as `tc -j actions ls` lists them.
fn actions_json(ns: &TestNamespace, kind: &str) -> Vec<serde_json::Value> {
    let listed = tc_json(ns, &["actions", "ls", "action", kind]);
    listed
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|entry| entry["actions"].as_array().cloned().unwrap_or_default())
        .collect()
}

async fn matchall(conn: &Connection<Route>, prio: u16, actions: ActionList) -> nlink::Result<()> {
    conn.add_filter_full(
        "d1",
        TcHandle::CLSACT_INGRESS,
        None,
        EthProto::ALL,
        FilterPriority::new(prio),
        MatchallFilter::new().actions(actions),
    )
    .await
}

/// #1003: an action takes the index it is given, and two filters that name
/// one kind and index share the action. Every action's parms had index 0,
/// so each filter got an action of its own.
#[tokio::test]
async fn two_filters_share_the_action_at_an_index() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_gact", "act_vlan", "act_skbedit");
    let (ns, conn) = clsact_dummy("ff-actindex")?;

    matchall(&conn, 1, ActionList::new().with(GactAction::pass().index(7))).await?;
    matchall(&conn, 2, ActionList::new().with(GactAction::pass().index(7))).await?;
    // And one that asks for none gets the kernel's, which is not 7.
    matchall(&conn, 3, ActionList::new().with(GactAction::pass())).await?;

    let gacts = actions_json(&ns, "gact");
    let indexes: Vec<u64> = gacts.iter().filter_map(|a| a["index"].as_u64()).collect();
    assert_eq!(gacts.len(), 2, "two gact actions for three filters: {gacts:?}");
    assert!(indexes.contains(&7), "one of them at index 7: {indexes:?}");
    let shared = gacts.iter().find(|a| a["index"] == 7).expect("index 7");
    assert_eq!(shared["bind"], 2, "two filters are bound to it: {shared}");

    // Other kinds take theirs the same way, through the builder and
    // through tc's word.
    use nlink::netlink::action::{SkbeditAction, VlanAction};
    let by_word = VlanAction::parse_params(&["pop", "index", "9"])?;
    assert_eq!(by_word.to_params()?, ["pop", "index", "9"]);
    matchall(&conn, 4, ActionList::new().with(by_word).with(SkbeditAction::new().priority(5).index(11))).await?;
    assert_eq!(actions_json(&ns, "vlan")[0]["index"], 9);
    assert_eq!(actions_json(&ns, "skbedit")[0]["index"], 11);

    let err = GactAction::parse_params(&["drop", "index"]).unwrap_err().to_string();
    assert!(err.contains("gact: `index` requires a value"), "{err}");
    assert!(GactAction::parse_params(&["drop", "index", "x"]).is_err_and(|e| e.to_string().contains("invalid index")));
    assert!(GactAction::drop().to_params()?.iter().all(|w| w != "index"), "no index, no word");
    Ok(())
}

/// #1003: `add_action` returns the index of the action it made: the one
/// asked for, or the one the kernel picked. It returned nothing, and the
/// only way to learn the index was to dump every action of the kind.
#[tokio::test]
async fn add_action_returns_the_index_of_the_action_it_made() -> nlink::Result<()> {
    require_root!();
    // A standalone action is CAP_NET_ADMIN in init_user_ns.
    nlink::require_host_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_gact");
    let (ns, conn) = clsact_dummy("ff-addaction")?;

    let picked = conn.add_action(GactAction::drop()).await?;
    let asked = conn.add_action(GactAction::pass().index(40)).await?;
    assert_ne!(picked, 0, "the kernel picked an index");
    assert_eq!(asked, 40);
    let listed: Vec<u64> = actions_json(&ns, "gact").iter().filter_map(|a| a["index"].as_u64()).collect();
    assert!(listed.contains(&u64::from(picked)) && listed.contains(&40), "tc lists both: {listed:?}");

    // An index that is taken is refused, and the action there is kept.
    let again = conn.add_action(GactAction::drop().index(40)).await;
    assert!(again.as_ref().is_err_and(|e| e.is_already_exists()), "{again:?}");
    let kept = actions_json(&ns, "gact").into_iter().find(|a| a["index"] == 40).expect("index 40");
    assert_eq!(kept["control_action"]["type"], "pass", "{kept}");

    // A filter binds to the shared action by its index.
    matchall(&conn, 1, ActionList::new().with(GactAction::pass().index(picked))).await?;
    let bound = actions_json(&ns, "gact").into_iter().find(|a| a["index"] == picked).expect("the shared action");
    assert_eq!(bound["bind"], 1, "{bound}");
    assert_eq!(bound["control_action"]["type"], "drop", "the filter got the shared action, not its own: {bound}");

    assert!(conn.get_action("gact", picked).await?.is_some_and(|a| a.index == picked));
    conn.del_filter("d1", TcHandle::CLSACT_INGRESS, EthProto::ALL, FilterPriority::new(1)).await?;
    // The kernel unbinds a deleted filter's actions a moment after the
    // delete returns, and refuses to delete a bound action (EPERM).
    let mut deleted = conn.del_action("gact", picked).await;
    for _ in 0..100 {
        if !deleted.as_ref().is_err_and(|e| e.is_permission_denied()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        deleted = conn.del_action("gact", picked).await;
    }
    deleted?;
    assert!(conn.get_action("gact", picked).await?.is_none());

    // With a dispatcher the echo is routed to the request, not to the
    // event streams.
    let conn = ns.connection()?.with_dispatcher();
    assert_eq!(conn.add_action(GactAction::drop().index(41)).await?, 41);
    let again = conn.add_action(GactAction::drop().index(41)).await;
    assert!(again.as_ref().is_err_and(|e| e.is_already_exists()), "{again:?}");
    assert_ne!(conn.add_action(GactAction::drop()).await?, 0);
    Ok(())
}

/// #1003: a declared action's index is compared. A tree that asks for
/// index 7 converges, and one that then asks for 8 is another tree.
#[tokio::test]
async fn a_declared_actions_index_converges_and_changes() -> nlink::Result<()> {
    use nlink::netlink::config::NetworkConfig;

    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_gact");

    fn tree(action: GactAction) -> NetworkConfig {
        NetworkConfig::new()
            .link("d0", |l| l.dummy().up())
            .qdisc("d0", |q| q.clsact())
            .tc("d0", move |t| {
                t.filter(
                    TcHandle::CLSACT_INGRESS,
                    FilterPriority::new(1),
                    EthProto::ALL,
                    MatchallFilter::new().actions(ActionList::new().with(action.clone())),
                )
            })
    }
    // The filter's own action: one a deleted filter was bound to is freed
    // a moment later, and may still be listed.
    let index_is = |want: u64| {
        move |ns: &TestNamespace| -> Result<(), String> {
            let shown = tc_json(ns, &["filter", "show", "dev", "d0", "ingress"]);
            let listed: Vec<u64> = shown
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|f| f["options"]["actions"].as_array().cloned().unwrap_or_default())
                .filter_map(|a| a["index"].as_u64())
                .collect();
            if listed == [want] { Ok(()) } else { Err(format!("the filter's gact is at {listed:?}, not at {want}")) }
        }
    };
    assert_converges(
        "ff-declindex",
        vec![
            case("an index", vec![tree(GactAction::pass().index(7))]).check(index_is(7)),
            case(
                "another index",
                vec![tree(GactAction::pass().index(7)), tree(GactAction::pass().index(8))],
            )
            .check(index_is(8)),
            // One that asks for none takes whatever is there.
            case("no index after one", vec![tree(GactAction::pass().index(7)), tree(GactAction::pass())])
                .check(index_is(7)),
        ],
    )
    .await
}

/// One filter's `tc -d filter show`, without what tells two installs of
/// it apart: the priority, and each action's index and reference counts.
fn filter_text(ns: &TestNamespace, dev: &str, prio: u16) -> String {
    use std::fmt::Write;
    let out = ns
        .exec("tc", &["-d", "filter", "show", "dev", dev, "ingress", "prio", &prio.to_string()])
        .unwrap_or_else(|e| panic!("tc filter show prio {prio}: {e}"));
    let mut text = String::new();
    for line in out.lines() {
        let mut words = line.split_whitespace();
        while let Some(w) = words.next() {
            match w {
                "index" | "ref" | "bind" => {
                    words.next();
                }
                // A u32 hash table's id counts up with each priority.
                "fh" | "ht" => {
                    let id = words.next().unwrap_or("");
                    let rest = if w == "fh" { id.split_once(':').map_or("", |(_, r)| r) } else { "" };
                    let _ = write!(text, "{w} :{rest} ");
                }
                w => {
                    text.push_str(w);
                    text.push(' ');
                }
            }
        }
        text.push('\n');
    }
    text
}

/// The packets each action of the filter at `prio` saw, in order.
fn action_packets(ns: &TestNamespace, dev: &str, prio: u16) -> Vec<u64> {
    let out = ns
        .exec("tc", &["-s", "filter", "show", "dev", dev, "ingress", "prio", &prio.to_string()])
        .unwrap_or_else(|e| panic!("tc -s filter show prio {prio}: {e}"));
    out.lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some("Sent")).then(|| words.nth(2)?.parse().ok()).flatten()
        })
        .collect()
}

/// #1004: a u32, a basic and an fw filter carry an action list. Each is
/// installed through `tc`, through the builder and through `parse_params`
/// with tc's own line, the three listed alike; then nlink's alone is given
/// traffic, and its actions count what matched and drop it.
///
/// Before, `actions` existed on flower, matchall and flow only: a u32
/// redirect to an IFB could not be written, and `parse_params` refused
/// the word `action`.
#[tokio::test]
async fn u32_basic_and_fw_filters_run_their_action_lists() -> nlink::Result<()> {
    use nlink::netlink::action::SkbeditAction;
    use nlink::netlink::filter::{BasicFilter, FwFilter, U32Filter};

    use crate::common::{topo::NsPair, traffic::deliver_udp};
    nlink::require_root!();
    nlink::require_modules!(
        "veth", "sch_ingress", "cls_u32", "cls_basic", "em_cmp", "cls_fw", "act_skbedit", "act_gact"
    );

    let pair = NsPair::new("ff-acts", 71).await?;
    let (ns, dev) = (&pair.b, pair.b_if);
    ns.exec("tc", &["qdisc", "add", "dev", dev, "clsact"])?;
    let conn = ns.connection()?;
    let to = |port: u16| std::net::SocketAddr::from((pair.b_addr, port));
    assert_eq!(deliver_udp(&pair.a, &pair.b, to(9000), 5), 5, "nothing is in the way yet");

    // What fw matches: the mark a u32 filter's own action sets on port
    // 9000, before the filters under test. `continue` goes on to them.
    conn.add_filter_full(
        dev,
        TcHandle::CLSACT_INGRESS,
        None,
        EthProto::IP,
        FilterPriority::new(1),
        U32Filter::parse_params(&["match", "ip", "dport", "9000", "0xffff", "action", "skbedit", "mark", "6", "continue"])?,
    )
    .await?;

    let list = || ActionList::new().with(SkbeditAction::new().mark(9)).with(GactAction::drop());
    let tail = ["action", "skbedit", "mark", "9", "pipe", "action", "drop"];
    enum Any {
        U32(U32Filter),
        Basic(BasicFilter),
        Fw(FwFilter),
    }
    // Its kind, an fw's handle, its own words, the builder's, and tc's
    // line through parse_params.
    type Kind<'a> = (&'a str, Option<&'a str>, &'a [&'a str], Any, fn(&[&str]) -> nlink::Result<Any>);
    let kinds: [Kind; 3] = [
        (
            "u32",
            None,
            &["match", "ip", "dport", "9000", "0xffff"],
            Any::U32(U32Filter::new().match_dst_port(9000).actions(list())),
            |w| Ok(Any::U32(U32Filter::parse_params(w)?)),
        ),
        (
            "basic",
            None,
            &["match", "cmp(u16 at 2 layer transport eq 9000)"],
            Any::Basic(BasicFilter::parse_params(&["match", "cmp(u16 at 2 layer transport eq 9000)"])?.actions(list())),
            |w| Ok(Any::Basic(BasicFilter::parse_params(w)?)),
        ),
        ("fw", Some("6"), &[], Any::Fw(FwFilter::new().mark(6).actions(list())), |w| {
            Ok(Any::Fw(FwFilter::parse_params(w)?))
        }),
    ];
    for (kind, handle, own, built, parse) in kinds {
        let mut line: Vec<&str> = own.to_vec();
        line.extend_from_slice(&tail);

        let mut args = vec!["filter", "add", "dev", dev, "ingress", "protocol", "ip", "prio", "10"];
        if let Some(handle) = handle {
            args.extend(["handle", handle]);
        }
        args.push(kind);
        args.extend(&line);
        ns.exec("tc", &args)?;
        let handle = handle.map(|h| TcHandle::from_raw(h.parse().expect("a mark")));
        for (prio, config) in [(11, built), (12, parse(&line)?)] {
            let (parent, prio) = (TcHandle::CLSACT_INGRESS, FilterPriority::new(prio));
            match config {
                Any::U32(f) => conn.add_filter_full(dev, parent, handle, EthProto::IP, prio, f).await,
                Any::Basic(f) => conn.add_filter_full(dev, parent, handle, EthProto::IP, prio, f).await,
                Any::Fw(f) => conn.add_filter_full(dev, parent, handle, EthProto::IP, prio, f).await,
            }
            .unwrap_or_else(|e| panic!("{kind} at prio {prio:?}: {e}"));
        }
        let theirs = filter_text(ns, dev, 10);
        assert!(theirs.contains("skbedit") && theirs.contains("gact action drop"), "{kind}: {theirs}");
        assert_eq!(filter_text(ns, dev, 11), theirs, "{kind}: the builder's");
        assert_eq!(filter_text(ns, dev, 12), theirs, "{kind}: parse_params'");

        // nlink's filter alone, with traffic it matches and traffic it
        // does not.
        ns.exec("tc", &["filter", "del", "dev", dev, "ingress", "prio", "10"])?;
        ns.exec("tc", &["filter", "del", "dev", dev, "ingress", "prio", "12"])?;
        assert_eq!(deliver_udp(&pair.a, &pair.b, to(9001), 5), 5, "{kind}: another port passes");
        assert_eq!(action_packets(ns, dev, 11), [0, 0], "{kind}: and is not counted");
        assert_eq!(deliver_udp(&pair.a, &pair.b, to(9000), 5), 0, "{kind}: the list ends in a drop");
        assert_eq!(action_packets(ns, dev, 11), [5, 5], "{kind}: each action saw the five");
        ns.exec("tc", &["filter", "del", "dev", dev, "ingress", "prio", "11"])?;
    }
    Ok(())
}

/// #1004: a declared u32 filter's actions converge, and change in place.
#[tokio::test]
async fn a_declared_u32_filters_actions_converge_and_change() -> nlink::Result<()> {
    use nlink::netlink::action::SkbeditAction;
    use nlink::netlink::config::NetworkConfig;
    use nlink::netlink::filter::U32Filter;

    use crate::common::converge::{assert_converges, case};
    nlink::require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_u32", "act_skbedit", "act_gact");

    let declare = |actions: Option<ActionList>| {
        let filter = U32Filter::new().match_dst_port(9000);
        let filter = match actions {
            Some(actions) => filter.actions(actions),
            None => filter,
        };
        NetworkConfig::new()
            .link("d0", |l| l.dummy().up())
            .qdisc("d0", |q| q.clsact())
            .tc("d0", |t| t.filter(TcHandle::CLSACT_INGRESS, FilterPriority::new(1), EthProto::IP, filter))
    };
    let shows = |want: &'static [&'static str], not: &'static [&'static str]| {
        move |ns: &TestNamespace| -> Result<(), String> {
            let text = filter_text(ns, "d0", 1);
            match (want.iter().find(|w| !text.contains(**w)), not.iter().find(|w| text.contains(**w))) {
                (None, None) => Ok(()),
                (missing, extra) => Err(format!("missing {missing:?}, unexpected {extra:?} in:\n{text}")),
            }
        }
    };
    let two = || declare(Some(ActionList::new().with(SkbeditAction::new().mark(9)).with(GactAction::drop())));
    let one = || declare(Some(ActionList::new().with(GactAction::pass())));
    assert_converges(
        "ff-u32-acts",
        vec![
            case("two actions", vec![two()]).check(shows(&["skbedit", "mark 9", "gact action drop"], &[])),
            case("two, then one", vec![two(), one()]).check(shows(&["gact action pass"], &["skbedit", "drop"])),
            case("one, then two", vec![one(), two()]).check(shows(&["skbedit", "gact action drop"], &["action pass"])),
            case("two, then none", vec![two(), declare(None)])
                .check(shows(&["match 00002328/0000ffff"], &["action order"])),
            case("none, then one", vec![declare(None), one()]).check(shows(&["gact action pass"], &[])),
        ],
    )
    .await
}

/// #1004: a bpf filter carries an action list. A classifier that returns
/// -1 (a match) with `action drop` is installed through `tc`, through the
/// builder and through `parse_params`, listed alike, and nlink's alone
/// drops the traffic it is given. Not in direct-action mode: there the
/// kernel runs no list.
#[tokio::test]
async fn a_bpf_filter_runs_its_action_list() -> nlink::Result<()> {
    use nlink::netlink::filter::BpfFilter;

    use crate::common::{topo::NsPair, traffic::deliver_udp};
    use crate::tc::{BPF_PROG_TYPE_SCHED_CLS, BpfPin};
    nlink::require_root!();
    // Loading a program needs CAP_BPF in the initial user namespace.
    nlink::require_host_root!();
    nlink::require_modules!("veth", "sch_ingress", "cls_bpf", "act_gact", "act_skbedit");

    let pin = BpfPin::load_returning("ff-acts", BPF_PROG_TYPE_SCHED_CLS, -1)?;
    let path = pin.path.to_str().expect("a UTF-8 path");
    let pair = NsPair::new("ff-bpfacts", 72).await?;
    let (ns, dev) = (&pair.b, pair.b_if);
    ns.exec("tc", &["qdisc", "add", "dev", dev, "clsact"])?;
    let conn = ns.connection()?;
    let to = std::net::SocketAddr::from((pair.b_addr, 9000));

    let line = ["pinned", path, "action", "skbedit", "mark", "9", "pipe", "action", "drop"];
    let mut args = vec!["filter", "add", "dev", dev, "ingress", "protocol", "ip", "prio", "10", "bpf"];
    args.extend(line);
    ns.exec("tc", &args)?;
    let list = ActionList::new().with(nlink::netlink::action::SkbeditAction::new().mark(9)).with(GactAction::drop());
    for (prio, filter) in [(11, BpfFilter::from_pinned(&pin.path)?.actions(list)), (12, BpfFilter::parse_params(&line)?)] {
        conn.add_filter_full(dev, TcHandle::CLSACT_INGRESS, None, EthProto::IP, FilterPriority::new(prio), filter)
            .await?;
    }
    // One program, so one id. tc also names a pinned program after its
    // file (`<file>:[*fsobj]`, TCA_BPF_NAME) and nlink sends no name: a
    // label, left out of the comparison.
    let text = |prio| filter_text(ns, dev, prio).replace(&format!("{}:[*fsobj] ", pin.path.file_name().unwrap().to_str().unwrap()), "");
    let theirs = text(10);
    assert!(theirs.contains("skbedit") && theirs.contains("gact action drop"), "{theirs}");
    assert_eq!(text(11), theirs, "the builder's");
    assert_eq!(text(12), theirs, "parse_params'");

    ns.exec("tc", &["filter", "del", "dev", dev, "ingress", "prio", "10"])?;
    ns.exec("tc", &["filter", "del", "dev", dev, "ingress", "prio", "12"])?;
    assert_eq!(deliver_udp(&pair.a, &pair.b, to, 5), 0, "the list ends in a drop");
    assert_eq!(action_packets(ns, dev, 11), [5, 5], "each action saw the five");
    Ok(())
}

/// Every filter at `dev`'s ingress, as `tc -j filter show` lists it:
/// chain, priority and handle (a flower's number, a u32's `fh`).
fn ingress_filters(ns: &TestNamespace, dev: &str) -> Vec<(u64, u64, String)> {
    let shown = tc_json(ns, &["filter", "show", "dev", dev, "ingress"]);
    let mut all: Vec<(u64, u64, String)> = shown
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let opts = f.get("options")?;
            let handle = match (&opts["handle"], &opts["fh"]) {
                (serde_json::Value::Number(n), _) => n.to_string(),
                (_, serde_json::Value::String(fh)) => fh.clone(),
                _ => return None,
            };
            Some((f["chain"].as_u64().unwrap_or(0), f["pref"].as_u64()?, handle))
        })
        .collect();
    all.sort();
    all
}

/// #1005: one filter is deleted and read by its handle; the filters beside
/// it, at the same priority, at another priority and in another chain,
/// stay. `del_filter` names a priority alone, which the kernel reads as
/// every filter there, and there was no way to name one.
#[tokio::test]
async fn one_filter_is_deleted_and_read_by_its_handle() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_flower", "cls_u32", "act_gact");
    let (ns, conn) = clsact_dummy("ff-byhandle")?;
    let tc = |args: &str| {
        let mut all = vec!["filter", "add", "dev", "d1", "ingress"];
        all.extend(args.split_whitespace());
        ns.exec("tc", &all).map(drop)
    };
    tc("protocol ip pref 5 handle 1 flower ip_proto tcp action pass")?;
    tc("protocol ip pref 5 handle 2 flower ip_proto udp action pass")?;
    tc("protocol ip pref 6 handle 1 flower ip_proto tcp action pass")?;
    tc("chain 3 protocol ip pref 5 handle 1 flower ip_proto tcp action pass")?;
    tc("protocol ip pref 7 u32 match ip dport 80 0xffff action pass")?;
    tc("protocol ip pref 7 u32 match ip dport 81 0xffff action pass")?;
    let all = ingress_filters(&ns, "d1");
    let without = |gone: &[(u64, u64, &str)]| -> Vec<(u64, u64, String)> {
        all.iter().filter(|f| !gone.iter().any(|g| (g.0, g.1, g.2) == (f.0, f.1, f.2.as_str()))).cloned().collect()
    };
    let (ingress, ip) = (TcHandle::CLSACT_INGRESS, EthProto::IP);
    let (p5, p7) = (FilterPriority::new(5), FilterPriority::new(7));

    // Read one: the flower at 5 with handle 2, in chain 0 and not in 3.
    let got = conn.get_filter_by_handle("d1", ingress, 0, ip, p5, TcHandle::from_raw(2)).await?;
    let got = got.expect("the flower with handle 2");
    assert_eq!((got.kind(), got.handle_raw(), got.priority()), (Some("flower"), 2, p5));
    assert!(conn.get_filter_by_handle("d1", ingress, 3, ip, p5, TcHandle::from_raw(2)).await?.is_none());
    let in3 = conn.get_filter_by_handle("d1", ingress, 3, ip, p5, TcHandle::from_raw(1)).await?;
    assert_eq!(in3.and_then(|f| f.chain()), Some(3));
    let node = conn.get_filter_by_handle("d1", ingress, 0, ip, p7, TcHandle::from_raw(0x8000_0801)).await?;
    assert_eq!(node.map(|f| f.handle_raw()), Some(0x8000_0801), "a u32 node");

    // Delete one flower: its neighbour at 5, the one at 6 and chain 3's stay.
    conn.del_filter_by_handle("d1", ingress, 0, ip, p5, TcHandle::from_raw(1)).await?;
    assert_eq!(ingress_filters(&ns, "d1"), without(&[(0, 5, "1")]));
    // And one u32 node of two, the device named by its index.
    let d1 = conn.get_link_by_name("d1").await?.expect("d1").ifindex();
    conn.del_filter_by_handle(d1, ingress, 0, ip, p7, TcHandle::from_raw(0x8000_0800)).await?;
    assert_eq!(ingress_filters(&ns, "d1"), without(&[(0, 5, "1"), (0, 7, "800::800")]));

    // What is not there is not found, and nothing else goes.
    let again = conn.del_filter_by_handle("d1", ingress, 0, ip, p5, TcHandle::from_raw(1)).await;
    assert!(again.as_ref().is_err_and(|e| e.is_not_found()), "{again:?}");
    assert!(conn.get_filter_by_handle("d1", ingress, 0, ip, p5, TcHandle::from_raw(1)).await?.is_none());

    // A request that would name more than one filter is refused before it
    // is sent.
    for (prio, handle, says) in [(p5, 0, "handle 0"), (FilterPriority::new(0), 2, "priority 0")] {
        let err = conn.del_filter_by_handle("d1", ingress, 0, ip, prio, TcHandle::from_raw(handle)).await.unwrap_err();
        assert!(err.to_string().contains(says), "{err}");
        let err = conn.get_filter_by_handle("d1", ingress, 0, ip, prio, TcHandle::from_raw(handle)).await.unwrap_err();
        assert!(err.to_string().contains(says), "{err}");
    }
    assert_eq!(ingress_filters(&ns, "d1"), without(&[(0, 5, "1"), (0, 7, "800::800")]));
    Ok(())
}

/// #1005: the kernel's flush of one chain empties that chain and leaves the
/// parent's others, and the other hook. A chain with nothing in it, and a
/// parent with no qdisc, are `Ok`.
#[tokio::test]
async fn a_flush_empties_one_chain_and_leaves_the_rest() -> nlink::Result<()> {
    nlink::require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_flower", "act_gact");
    let (ns, conn) = clsact_dummy("ff-flushchain")?;
    for args in [
        "ingress protocol ip pref 5 flower ip_proto tcp action pass",
        "ingress chain 3 protocol ip pref 5 flower ip_proto tcp action pass",
        "ingress chain 3 protocol ip pref 6 flower ip_proto udp action pass",
        "ingress chain 4 protocol ip pref 5 flower ip_proto tcp action pass",
        "egress chain 3 protocol ip pref 5 flower ip_proto tcp action pass",
    ] {
        let mut all = vec!["filter", "add", "dev", "d1"];
        all.extend(args.split_whitespace());
        ns.exec("tc", &all)?;
    }
    let chains = |hook: &str| -> Vec<u64> {
        let shown = tc_json(&ns, &["filter", "show", "dev", "d1", hook]);
        let mut chains: Vec<u64> = shown
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f.get("options").is_some())
            .filter_map(|f| f["chain"].as_u64())
            .collect();
        chains.sort_unstable();
        chains
    };
    assert_eq!(chains("ingress"), [0, 3, 3, 4]);

    conn.flush_filter_chain("d1", TcHandle::CLSACT_INGRESS, 3).await?;
    assert_eq!(chains("ingress"), [0, 4], "chain 3 is empty, 0 and 4 are not");
    assert_eq!(chains("egress"), [3], "the other hook's chain 3 stays");

    conn.flush_filter_chain("d1", TcHandle::CLSACT_INGRESS, 9).await?;
    assert_eq!(chains("ingress"), [0, 4], "a chain that does not exist");
    ns.exec("ip", &["link", "add", "d2", "type", "dummy"])?;
    conn.flush_filter_chain("d2", TcHandle::CLSACT_INGRESS, 0).await?;
    Ok(())
}

/// A matchall at ingress priority 1 of `d0` carrying `police`, declared.
fn policed(police: nlink::netlink::action::PoliceAction) -> nlink::netlink::config::NetworkConfig {
    nlink::netlink::config::NetworkConfig::new()
        .link("d0", |l| l.dummy().up())
        .qdisc("d0", |q| q.clsact())
        .tc("d0", move |t| {
            t.filter(
                TcHandle::CLSACT_INGRESS,
                FilterPriority::new(1),
                EthProto::ALL,
                MatchallFilter::new().actions(ActionList::new().with(police.clone())),
            )
        })
}

/// Each of tc's police `lines`, installed by tc, is what the declaration
/// nlink parses from it says: the diff is empty. The declarative layer
/// compares the packet rate and burst, and the rate's overhead, mpu and
/// link layer, which `tc -d` does not all print (the mpu never).
async fn tc_installs_what_nlink_declares(prefix: &str, lines: &[&str]) -> nlink::Result<()> {
    use nlink::netlink::action::PoliceAction;
    let ns = TestNamespace::new(prefix)?;
    let conn = ns.connection()?;
    for line in lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        let declared = policed(PoliceAction::parse_params(&words)?);
        let applied = declared.apply(&conn).await?;
        assert!(applied.is_success(), "police {line}: {applied:?}");
        ns.exec("tc", &["filter", "del", "dev", "d0", "ingress"])?;
        let mut args = vec!["filter", "add", "dev", "d0", "ingress", "prio", "1", "protocol", "all", "matchall", "action", "police"];
        args.extend(&words);
        ns.exec("tc", &args)?;
        let diff = declared.diff(&conn).await?;
        assert!(diff.is_empty(), "police {line}: tc's differs from nlink's declaration: {diff:?}");
        ns.exec("tc", &["filter", "del", "dev", "d0", "ingress"])?;
    }
    Ok(())
}

/// #1006: a police packet rate, `pkts_rate` and `pkts_burst`: tc's lines
/// install what nlink declares of them, and a declared rate or burst that
/// changes converges.
#[tokio::test]
async fn a_police_packet_rate_reads_as_tcs_and_converges() -> nlink::Result<()> {
    use nlink::netlink::action::PoliceAction;

    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_police");
    tc_installs_what_nlink_declares(
        "ff-pps-tc",
        &["pkts_rate 1000 pkts_burst 100", "pkts_rate 20 pkts_burst 3 conform-exceed drop/pass", "pkts_rate 5 pkts_burst 1 drop"],
    )
    .await?;
    let pps = |rate, burst| policed(PoliceAction::new().packet_rate(rate, burst).exceed_drop());
    assert_converges(
        "ff-pps",
        vec![
            case("a packet rate", vec![pps(1000, 100)]),
            case("its rate changes", vec![pps(1000, 100), pps(2000, 100)]),
            case("its burst changes", vec![pps(1000, 100), pps(1000, 50)]),
        ],
    )
    .await
}

/// #1006: a police byte rate's `overhead`, `mpu` and `linklayer`: tc's
/// lines install what nlink declares of them, and each converges as it
/// changes. The police rate table needs root in the initial user
/// namespace.
#[tokio::test]
async fn police_framing_reads_as_tcs_and_converges() -> nlink::Result<()> {
    use nlink::netlink::action::PoliceAction;
    use nlink::netlink::psched::LinkLayer;
    use nlink::{Bytes, Rate};

    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_host_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_police");
    tc_installs_what_nlink_declares(
        "ff-frame-tc",
        &[
            "rate 1mbit burst 32k mpu 64",
            "rate 1mbit burst 32k overhead 14 linklayer atm",
            "rate 10mbit burst 50k peakrate 20mbit mtu 2k overhead 4 mpu 96 linklayer adsl",
            "rate 1mbit burst 32k drop",
            // #1046: bursts whose ticks are not whole in floating point.
            // 64k at 10mbit is 819199.99… ticks, which tc 6.15 rounds up
            // to 819200 and nlink cut to 819199. (tc before 6.15 cut the
            // time to whole microseconds first: 819187.)
            "rate 10mbit burst 64k",
            "rate 100mbit burst 32k",
            "rate 3mbit burst 10000",
        ],
    )
    .await?;
    let police = || PoliceAction::new().rate(Rate::mbit(1)).burst(Bytes::kib(32));
    assert_converges(
        "ff-frame",
        vec![
            case("an mpu", vec![policed(police().mpu(64))]),
            case("its mpu changes", vec![policed(police().mpu(64)), policed(police().mpu(96))]),
            case("an overhead comes", vec![policed(police()), policed(police().overhead(14))]),
            case("atm, then ethernet", vec![policed(police().linklayer(LinkLayer::Atm)), policed(police())]),
        ],
    )
    .await
}

/// #1006: bpf and simple take tc's bare verdict, and a goto, and write
/// them back as tc does: `verdict <kw>` was nlink's word, which tc does
/// not read. Loading a program needs root in the initial user namespace.
#[tokio::test]
async fn bpf_and_simple_take_a_bare_verdict_as_tc_does() -> nlink::Result<()> {
    use nlink::netlink::action::{BpfAction, SimpleAction};

    use crate::tc::{BPF_PROG_TYPE_SCHED_ACT, BpfPin};
    require_root!();
    nlink::require_host_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_matchall", "act_bpf", "act_simple");
    let pin = BpfPin::load("ff-verdict", BPF_PROG_TYPE_SCHED_ACT)?;
    let path = pin.path.to_str().expect("a UTF-8 pin");
    let (ns, conn) = clsact_dummy("ff-verdict")?;
    let file = pin.path.file_name().and_then(|f| f.to_str()).expect("a pin's name").to_string();
    for (kind, line) in [
        ("bpf", format!("pinned {path} drop")),
        ("bpf", format!("pinned {path} goto chain 3")),
        ("simple", "sdata hi pass".to_string()),
        ("simple", "sdata hi goto chain 4".to_string()),
    ] {
        let words: Vec<&str> = line.split_whitespace().collect();
        let mut args = vec!["filter", "add", "dev", "d1", "ingress", "prio", "1", "protocol", "all", "matchall", "action", kind];
        args.extend(&words);
        ns.exec("tc", &args)?;
        // Written back as tc wrote it, the verdict bare.
        let (list, tokens) = match kind {
            "bpf" => {
                let a = BpfAction::parse_params(&words)?;
                (ActionList::new().with(a.clone()), a.to_params()?)
            }
            _ => {
                let a = SimpleAction::parse_params(&words)?;
                (ActionList::new().with(a.clone()), a.to_params()?)
            }
        };
        assert_eq!(tokens, words, "{kind}");
        conn.add_filter_full("d1", TcHandle::CLSACT_INGRESS, None, EthProto::ALL, FilterPriority::new(2), MatchallFilter::new().actions(list))
            .await?;
        // tc names a pinned program `<file>:[*fsobj]`, and nlink sends no
        // name: the program, its verdict and the rest must agree.
        let theirs = filter_text(&ns, "d1", 1).replace(&format!("{file}:[*fsobj] "), "");
        assert_eq!(theirs, filter_text(&ns, "d1", 2), "{kind} {line}: tc's, then nlink's");
        ns.exec("tc", &["filter", "del", "dev", "d1", "ingress"])?;
    }
    Ok(())
}

/// #1007: tc's masked-port lines install, through flower's `parse_params`,
/// the filter tc installs: `tc -d filter show` lists both alike. nlink
/// wrote a port exact, with no mask, and read no `port/mask`.
#[tokio::test]
async fn flower_masked_ports_install_as_tcs() -> nlink::Result<()> {
    use nlink::netlink::filter::FlowerFilter;
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_flower", "act_gact");
    let (ns, conn) = clsact_dummy("ff-portmask")?;
    for line in [
        "ip_proto tcp dst_port 80/0xfff0 action drop",
        "ip_proto udp src_port 1024/0xfc00 dst_port 53 action pass",
        "ip_proto sctp dst_port 0x50/0xfff0 action drop",
        "ip_proto tcp src_port 81/65520 action drop",
    ] {
        let words: Vec<&str> = line.split_whitespace().collect();
        let mut args = vec!["filter", "add", "dev", "d1", "ingress", "prio", "1", "protocol", "ip", "flower"];
        args.extend(&words);
        ns.exec("tc", &args)?;
        let flower = FlowerFilter::parse_params(&words)?;
        conn.add_filter_full("d1", TcHandle::CLSACT_INGRESS, None, EthProto::IP, FilterPriority::new(2), flower).await?;
        let theirs = filter_text(&ns, "d1", 1);
        assert!(theirs.contains('/'), "{line}: tc lists a mask: {theirs}");
        assert_eq!(theirs, filter_text(&ns, "d1", 2), "{line}: tc's, then nlink's");
        ns.exec("tc", &["filter", "del", "dev", "d1", "ingress"])?;
    }
    Ok(())
}

/// #1007: a declared masked port, and a tunnel's source port, converge,
/// and so does each change to them: a mask that changes, goes or comes,
/// and a port that does. The kernel dumps an exact port with an all-ones
/// mask, so a declaration that dropped a mask compared equal to the live
/// filter that kept it, until nlink sent the mask too.
#[tokio::test]
async fn a_declared_flowers_masked_port_and_tunnel_source_port_converge() -> nlink::Result<()> {
    use nlink::netlink::config::NetworkConfig;
    use nlink::netlink::filter::FlowerFilter;

    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("dummy", "sch_ingress", "cls_flower", "act_gact");
    fn tree(flower: FlowerFilter) -> NetworkConfig {
        NetworkConfig::new()
            .link("d0", |l| l.dummy().up())
            .qdisc("d0", |q| q.clsact())
            .tc("d0", move |t| {
                t.filter(
                    TcHandle::CLSACT_INGRESS,
                    FilterPriority::new(1),
                    EthProto::IP,
                    flower.clone().actions(ActionList::new().with(GactAction::drop())),
                )
            })
    }
    let tcp = || FlowerFilter::new().ipv4().ip_proto_tcp();
    let shows = |want: &'static str| {
        move |ns: &TestNamespace| -> Result<(), String> {
            let out = ns.exec("tc", &["-d", "filter", "show", "dev", "d0", "ingress"]).map_err(|e| e.to_string())?;
            if out.contains(want) { Ok(()) } else { Err(format!("tc does not list `{want}`: {out}")) }
        }
    };
    let enc = |port| FlowerFilter::new().ipv4().enc_src_port(port);
    assert_converges(
        "ff-portconv",
        vec![
            case("a masked dst port", vec![tree(tcp().dst_port_masked(80, 0xfff0))]).check(shows("dst_port 80/0xfff0")),
            case("a masked src port", vec![tree(tcp().src_port_masked(1024, 0xfc00))]).check(shows("src_port 1024/0xfc00")),
            case(
                "its mask changes",
                vec![tree(tcp().dst_port_masked(80, 0xfff0)), tree(tcp().dst_port_masked(80, 0xff00))],
            )
            .check(shows("dst_port 80/0xff00")),
            case("its mask goes", vec![tree(tcp().dst_port_masked(80, 0xfff0)), tree(tcp().dst_port(80))])
                .check(shows("dst_port 80\n")),
            case("a mask comes", vec![tree(tcp().dst_port(80)), tree(tcp().dst_port_masked(80, 0xfff0))])
                .check(shows("dst_port 80/0xfff0")),
            case("a tunnel source port", vec![tree(enc(4000))]),
            case("it changes", vec![tree(enc(4000)), tree(enc(4001))]),
            case("it goes", vec![tree(enc(4000)), tree(FlowerFilter::new().ipv4())]),
        ],
    )
    .await
}

/// #1019's fw leftover: an fw filter with no mark and no options, tc's
/// `fw` with nothing after it, installs, and classifies as tc's does: a
/// packet whose mark is one of the qdisc's class ids goes to that class.
/// The kernel takes an fw with neither options nor a handle as the old
/// classifier (`fw_change`: "Succeed if it is old method") and refuses one
/// with an empty `TCA_OPTIONS`, which nlink sent. (The kernel's own dump of
/// such a filter fails, `tc filter show` included, so traffic tells.)
#[tokio::test]
async fn an_fw_filter_with_no_mark_classifies_by_the_mark_as_tcs() -> nlink::Result<()> {
    use nlink::netlink::filter::FwFilter;

    use crate::common::{counters::class_stats, traffic::send_udp};
    require_root!();
    nlink::require_modules!("dummy", "sch_htb", "cls_fw", "nf_tables");
    let ns = TestNamespace::new("ff-fwbare")?;
    let conn = ns.connection()?;
    for args in [
        "link add d1 type dummy",
        "link set d1 up",
        "addr add 10.77.0.1/24 dev d1",
    ] {
        ns.exec("ip", &args.split_whitespace().collect::<Vec<_>>())?;
    }
    // Every packet out carries the mark 1:10, the class's id.
    ns.exec(
        "nft",
        &["add table ip m; add chain ip m out { type filter hook output priority 0; }; add rule ip m out meta mark set 0x10010"],
    )?;
    let d1 = conn.get_link_by_name("d1").await?.expect("d1").ifindex();
    let mut counted = Vec::new();
    for by_tc in [true, false] {
        ns.exec("tc", &["qdisc", "replace", "dev", "d1", "root", "handle", "1:", "htb"])?;
        ns.exec("tc", &["class", "add", "dev", "d1", "parent", "1:", "classid", "1:10", "htb", "rate", "100mbit"])?;
        if by_tc {
            ns.exec("tc", &["filter", "add", "dev", "d1", "parent", "1:", "protocol", "ip", "prio", "1", "fw"])?;
        } else {
            conn.add_filter_full(d1, TcHandle::major_only(1), None, EthProto::IP, FilterPriority::new(1), FwFilter::new()).await?;
            // tc's own line, through parse_params, is the same filter.
            ns.exec("tc", &["qdisc", "del", "dev", "d1", "root"])?;
            ns.exec("tc", &["qdisc", "add", "dev", "d1", "root", "handle", "1:", "htb"])?;
            ns.exec("tc", &["class", "add", "dev", "d1", "parent", "1:", "classid", "1:10", "htb", "rate", "100mbit"])?;
            let parsed = FwFilter::parse_params(&[])?;
            conn.add_filter_full(d1, TcHandle::major_only(1), None, EthProto::IP, FilterPriority::new(1), parsed).await?;
        }
        assert_eq!(send_udp(&ns, &["10.77.0.2:9"], 7), 7);
        counted.push(class_stats(&conn, d1, TcHandle::new(1, 0x10)).await?.map(|(packets, _)| packets));
        ns.exec("tc", &["qdisc", "del", "dev", "d1", "root"])?;
    }
    assert_eq!(counted, [Some(7), Some(7)], "class 1:10's packets: tc's fw, then nlink's");
    Ok(())
}
