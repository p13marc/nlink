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
