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

fn h(major: u16, minor: u16) -> TcHandle {
    TcHandle::new(major, minor)
}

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
