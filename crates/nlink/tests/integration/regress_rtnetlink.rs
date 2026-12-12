//! Regression tests for the rtnetlink and declarative findings of the
//! 2026-12-12 pre-release review (#1019).
//!
//! Each test states what should hold. Where it does not yet, that one
//! assertion is a `known_bug!` naming the issue; it fails as soon as the
//! behaviour is right, and the PR that fixes the bug makes it an `assert!`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nlink::netlink::bridge_vlan::{
    BridgeVlanBuilder, BridgeVlanEntryOptionsBuilder, BridgeVlanState,
};
use nlink::netlink::config::{NetworkConfig, PlanOptions};
use nlink::netlink::devconf::Ipv4Devconf;
use nlink::netlink::route::Ipv6Route;
use nlink::netlink::rule::RuleBuilder;
use nlink::netlink::srv6::{Srv6Encap, Srv6LocalBuilder, Srv6Mode};
use nlink::reconcile::ExecOptions;
use serde_json::Value;

use crate::common::TestNamespace;
use crate::common::converge::ip_json;
use crate::common::known_bug::said;

/// The entries of a JSON array, or none.
fn items(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// A JSON scalar as text: `ip` prints a table as `"100"` and a priority as `100`.
fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_string)
}

/// The policy rules of `ns`, as `ip -j rule show` lists them.
fn rules(ns: &TestNamespace) -> Vec<Value> {
    items(&ip_json(ns, &["rule", "show"]).expect("ip rule show"))
}

/// Run `ip` with each argument list in turn.
fn ip_all(ns: &TestNamespace, commands: &[&[&str]]) -> nlink::Result<()> {
    for args in commands {
        ns.exec("ip", args)?;
    }
    Ok(())
}

/// #926: a prefix that does not parse is refused. It used to be dropped, and
/// the rule installed with no selector at all.
#[tokio::test]
async fn a_rule_prefix_that_does_not_parse_does_not_become_from_all() -> nlink::Result<()> {
    require_root!();
    let ns = TestNamespace::new("rg-ruleparse")?;
    let conn = ns.connection()?;

    // A CIDR pasted into the address argument.
    let added = conn
        .add_rule(RuleBuilder::v4().from_prefix("10.0.0.0/8", 8).table(100))
        .await;
    let from_all = rules(&ns)
        .iter()
        .any(|r| text(&r["table"]) == "100" && text(&r["src"]) == "all");
    assert!(
        added.is_err() || !from_all,
        "a rule whose prefix does not parse is refused, not installed as `from all lookup 100`"
    );
    Ok(())
}

/// #926: a rule delete that names neither a priority nor a selector is
/// refused. The kernel reads every unset field as a wildcard and deletes the
/// first rule, which is `0: from all lookup local`.
#[tokio::test]
async fn a_rule_delete_that_names_nothing_is_refused() -> nlink::Result<()> {
    require_root!();
    let ns = TestNamespace::new("rg-ruledel")?;
    let conn = ns.connection()?;
    ns.exec(
        "ip",
        &[
            "rule",
            "add",
            "pref",
            "100",
            "from",
            "10.1.0.0/16",
            "lookup",
            "100",
        ],
    )?;
    let has = |pref: u64| rules(&ns).iter().any(|r| r["priority"] == pref);
    assert!(
        has(0) && has(100),
        "the local rule and the seeded one: {:?}",
        rules(&ns)
    );

    let deleted = conn
        .del_rule(RuleBuilder::v4().from_prefix("10.0.0.o", 8))
        .await;

    assert!(has(100), "the seeded rule is not what the delete named");
    assert!(
        deleted.is_err() && has(0),
        "a delete that names nothing is refused and the local rule stays (got {}, local rule present: {})",
        said(&deleted),
        has(0)
    );

    // With no bad address either: nothing named at all, in each form.
    let bare = conn.del_rule(RuleBuilder::v4()).await;
    let bare_if_exists = conn.del_rule_if_exists(RuleBuilder::v4().invert()).await;
    assert!(
        bare.is_err() && bare_if_exists.is_err() && has(0) && has(100),
        "an empty delete is refused (got {} and {}): {:?}",
        said(&bare),
        said(&bare_if_exists),
        rules(&ns)
    );
    // A delete that names the seeded rule's selector still removes it, and
    // only it.
    conn.del_rule(RuleBuilder::v4().from_prefix("10.1.0.0", 16)).await?;
    assert!(!has(100) && has(0), "{:?}", rules(&ns));
    Ok(())
}

/// #927: a declared rule with a zero-length prefix converges. The kernel
/// does not echo a /0 selector, so the rule was added again on every apply.
#[tokio::test]
async fn a_declared_rule_with_a_zero_length_prefix_converges() -> nlink::Result<()> {
    require_root!();
    let ns = TestNamespace::new("rg-rule0")?;
    let conn = ns.connection()?;
    let cfg = NetworkConfig::new().rule(100, |r| r.from(Ipv4Addr::UNSPECIFIED, 0).table(100));

    assert!(cfg.apply(&conn).await?.is_success(), "the first apply");
    assert!(cfg.apply(&conn).await?.is_success(), "the second apply");

    let empty = cfg.diff(&conn).await?.is_empty();
    let at_100 = rules(&ns).iter().filter(|r| r["priority"] == 100).count();
    assert!(at_100 >= 1, "the rule was installed");
    assert!(
        empty && at_100 == 1,
        "the second diff is empty and one rule is at pref 100 (diff empty: {empty}, rules: {at_100})"
    );
    Ok(())
}

/// #927: the same for each way a zero-length prefix is written, in both
/// families, from JSON too: `"from": "::/0"` is how an IPv6 rule is spelled
/// there, so the family has to survive. Each config converges, and going
/// from one spelling to another changes nothing in the kernel.
#[tokio::test]
async fn every_spelling_of_a_rule_from_anywhere_converges() -> nlink::Result<()> {
    require_root!();
    let v6 = Ipv6Addr::UNSPECIFIED;
    let v4 = Ipv4Addr::UNSPECIFIED;
    let json = |rule: &str| {
        NetworkConfig::from_json_str(&format!(r#"{{"rules":[{rule}]}}"#)).expect("a valid config")
    };
    let steps = [
        NetworkConfig::new()
            .rule(100, |r| r.from(v4, 0).table(100))
            .rule(200, |r| r.from(v6, 0).table(200)),
        NetworkConfig::new()
            .rule(100, |r| r.to(v4, 0).table(100))
            .rule(200, |r| r.from(v6, 0).to(v6, 0).table(200)),
        NetworkConfig::new().rule(100, |r| r.table(100)).rule(200, |r| r.ipv6().table(200)),
        json(
            r#"{"priority":100,"to":"0.0.0.0/0","action":{"table":100}},
               {"priority":200,"from":"::/0","action":{"table":200}}"#,
        ),
        // And a prefix with a length is still a selector.
        NetworkConfig::new()
            .rule(100, |r| r.from(Ipv4Addr::new(10, 0, 0, 0), 8).to(v4, 0).table(100))
            .rule(200, |r| r.from(v6, 0).to("fd00::".parse::<Ipv6Addr>().unwrap(), 8).table(200)),
    ];
    let ns = TestNamespace::new("rg-rule0all")?;
    crate::common::converge::assert_transition_with_previous(&ns, &steps, async |i, _conn| {
        for (family, pref, table) in [("-4", 100, "100"), ("-6", 200, "200")] {
            let all = items(&ip_json(&ns, &[family, "rule", "show"])?);
            let at: Vec<&Value> = all.iter().filter(|r| r["priority"] == pref).collect();
            let [rule] = at[..] else {
                return Err(format!("step {}: {} rules at pref {pref}: {all:?}", i + 1, at.len()));
            };
            let selector = if i < 4 {
                text(&rule["src"]) == "all" && rule.get("dst").is_none()
            } else if pref == 100 {
                text(&rule["src"]) == "10.0.0.0" && rule["srclen"] == 8
            } else {
                text(&rule["dst"]) == "fd00::" && rule["dstlen"] == 8
            };
            if text(&rule["table"]) != table || !selector {
                return Err(format!("step {}: pref {pref} is {rule}", i + 1));
            }
        }
        Ok(())
    })
    .await
}

/// #928: an IPv6 default route with no gateway survives a JSON round trip.
/// It was written as `"default"` and read back as `0.0.0.0/0`.
#[cfg(feature = "serde")]
#[test]
fn an_ipv6_default_route_without_a_gateway_round_trips_through_json() {
    let cfg = NetworkConfig::new()
        .route("::/0", |r| r.dev("wg0"))
        .expect("a valid route");
    let json = cfg.to_json_string().expect("the config serializes");
    let back = NetworkConfig::from_json_str(&json);
    assert!(
        back.as_ref().is_ok_and(|back| *back == cfg),
        "`::/0 dev wg0` reads back as itself from {json}"
    );
    assert!(!json.contains("0.0.0.0") && json.contains("::/0"), "{json}");
}

/// #928: a plan is stored with its routes written the same way, so a
/// stored "delete ::/0 dev d0" must not be read again as "delete 0.0.0.0/0 dev
/// d0": that is the IPv4 default route.
#[cfg(feature = "serde")]
#[tokio::test]
async fn a_stored_plan_deletes_the_ipv6_default_route_it_names() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-v6default")?;
    let conn = ns.connection()?;
    let base = || {
        NetworkConfig::new()
            .link("d0", |l| l.dummy().up())
            .route("0.0.0.0/0", |r| r.dev("d0"))
            .expect("a valid route")
    };
    let with_v6 = base().route("::/0", |r| r.dev("d0")).expect("a valid route");
    assert!(with_v6.apply(&conn).await?.is_success(), "both default routes install");
    let defaults = |family: &str| {
        items(&ip_json(&ns, &[family, "route", "show", "default"]).expect("ip route show")).len()
    };
    assert_eq!((defaults("-4"), defaults("-6")), (1, 1), "one default route per family");

    // The plan that drops the IPv6 one, through JSON and back.
    let plan = base()
        .diff_with_options(&conn, PlanOptions::default().previous(with_v6.clone()))
        .await?
        .plan();
    let stored = serde_json::to_string(&plan).expect("a plan serializes");
    let reloaded: nlink::netlink::config::Plan =
        serde_json::from_str(&stored).expect("and reads back");
    assert!(
        reloaded.apply(&conn, ExecOptions::default()).await?.is_success(),
        "the reloaded plan applies"
    );
    assert_eq!(
        (defaults("-4"), defaults("-6")),
        (1, 0),
        "the reloaded plan removed the IPv6 default route and left the IPv4 one: {stored}"
    );
    Ok(())
}

/// The flags of VLAN `vid` on `dev`, as `bridge -j vlan show` prints them;
/// `None` when `dev` is not a member.
fn vlan_flags(ns: &TestNamespace, dev: &str, vid: u64) -> Option<Vec<String>> {
    let out = ns
        .exec("bridge", &["-j", "vlan", "show", "dev", dev])
        .expect("bridge vlan show");
    let ports: Value = serde_json::from_str(&out).expect("bridge prints JSON");
    let vlans = items(&items(&ports).first()?["vlans"]);
    let vlan = vlans.iter().find(|v| v["vlan"] == vid)?;
    Some(items(&vlan["flags"]).iter().map(text).collect())
}

/// A VLAN-filtering bridge `br0` with the veth `ve0` as a port, both up.
fn vlan_bridge(ns: &TestNamespace) -> nlink::Result<()> {
    ip_all(
        ns,
        &[
            &[
                "link",
                "add",
                "br0",
                "type",
                "bridge",
                "vlan_filtering",
                "1",
            ],
            &["link", "add", "ve0", "type", "veth", "peer", "name", "ve1"],
            &["link", "set", "ve0", "master", "br0"],
            &["link", "set", "br0", "up"],
            &["link", "set", "ve0", "up"],
        ],
    )
}

/// #929: setting a per-VLAN option leaves the VLAN's membership flags
/// alone. Without `BRIDGE_VLAN_INFO_ONLY_OPTS` the request also re-added the
/// VLAN with no flags, so the port lost PVID and untagged.
#[tokio::test]
async fn setting_a_vlan_option_keeps_the_vlans_pvid_and_untagged_flags() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("bridge", "veth");
    let ns = TestNamespace::new("rg-vlanopt")?;
    let conn = ns.connection()?;
    vlan_bridge(&ns)?;
    let both = |flags: &Option<Vec<String>>| {
        flags.as_ref().is_some_and(|f| {
            f.iter().any(|f| f == "PVID") && f.iter().any(|f| f == "Egress Untagged")
        })
    };
    let before = vlan_flags(&ns, "ve0", 1);
    assert!(
        both(&before),
        "a new port has VLAN 1 as PVID, untagged: {before:?}"
    );

    conn.set_bridge_vlan_entry_options(
        BridgeVlanEntryOptionsBuilder::new(1)
            .dev("ve0")
            .state(BridgeVlanState::Forwarding),
    )
    .await?;

    let after = vlan_flags(&ns, "ve0", 1);
    assert!(
        both(&after),
        "VLAN 1 on ve0 is still PVID and untagged after an option was set (flags: {after:?})"
    );
    // The option itself arrived.
    let state = |vid: u16, options: &[nlink::netlink::bridge_vlan::BridgeVlanEntryOptions]| {
        options.iter().find(|o| o.vid() == vid).and_then(|o| o.state())
    };
    let options = conn.get_bridge_vlan_entry_options("ve0").await?;
    assert_eq!(state(1, &options), Some(BridgeVlanState::Forwarding), "{options:?}");
    conn.set_bridge_vlan_entry_options(
        BridgeVlanEntryOptionsBuilder::new(1).dev("ve0").state(BridgeVlanState::Blocking),
    )
    .await?;
    let options = conn.get_bridge_vlan_entry_options("ve0").await?;
    assert_eq!(state(1, &options), Some(BridgeVlanState::Blocking), "{options:?}");
    assert!(both(&vlan_flags(&ns, "ve0", 1)), "and the flags are still there");

    // A VLAN the port is not a member of is not created by the way.
    let absent = conn
        .set_bridge_vlan_entry_options(
            BridgeVlanEntryOptionsBuilder::new(20).dev("ve0").state(BridgeVlanState::Forwarding),
        )
        .await;
    assert!(
        absent.as_ref().is_err_and(|e| e.is_not_found()) && vlan_flags(&ns, "ve0", 20).is_none(),
        "options for a VLAN that is not on the port: {}; listed: {:?}",
        said(&absent),
        vlan_flags(&ns, "ve0", 20)
    );
    Ok(())
}

/// #930: a VLAN can be added on the bridge device itself, as
/// `bridge vlan add dev br0 vid 10 self` does.
#[tokio::test]
async fn a_vlan_can_be_added_on_the_bridge_device_itself() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("bridge", "veth");
    let ns = TestNamespace::new("rg-vlanself")?;
    let conn = ns.connection()?;
    vlan_bridge(&ns)?;

    let added = conn
        .add_bridge_vlan(BridgeVlanBuilder::new(10).dev("br0"))
        .await;

    let listed = vlan_flags(&ns, "br0", 10).is_some();
    assert!(
        added.is_ok() && listed,
        "VLAN 10 is on br0 (add: {}, listed by bridge: {listed})",
        said(&added)
    );

    // Every other way in, each of which was EOPNOTSUPP: a PVID, a range, a
    // delete, by index, and with the lookup spared.
    let has = |flag: &str, vid: u64| {
        vlan_flags(&ns, "br0", vid).is_some_and(|flags| flags.iter().any(|f| f == flag))
    };
    assert!(has("PVID", 1), "the bridge starts with VLAN 1 as its PVID");
    conn.set_bridge_pvid("br0", 10).await?;
    assert!(has("PVID", 10) && !has("PVID", 1), "the PVID moved to VLAN 10");
    conn.del_bridge_vlan("br0", 1).await?;
    assert!(vlan_flags(&ns, "br0", 1).is_none(), "VLAN 1 left the bridge");

    let br0 = conn.get_link_by_name("br0").await?.expect("br0").ifindex();
    conn.add_bridge_vlan(BridgeVlanBuilder::new(20).ifindex(br0).range(22)).await?;
    conn.add_bridge_vlan(BridgeVlanBuilder::new(30).ifindex(br0).on_bridge()).await?;
    conn.add_bridge_vlan_tagged(br0, 31).await?;
    for vid in [20, 21, 22, 30, 31] {
        assert!(vlan_flags(&ns, "br0", vid).is_some(), "VLAN {vid} is on br0");
    }
    conn.del_bridge_vlan_range("br0", 20, 22).await?;
    conn.del_bridge_vlan_by_index(br0, 30).await?;
    for vid in [20, 21, 22, 30] {
        assert!(vlan_flags(&ns, "br0", vid).is_none(), "VLAN {vid} left br0");
    }

    // None of it touched the port, and a port's requests go where they did.
    assert!(vlan_flags(&ns, "ve0", 10).is_none() && vlan_flags(&ns, "ve0", 1).is_some());
    conn.add_bridge_vlan(BridgeVlanBuilder::new(10).dev("ve0")).await?;
    conn.set_bridge_pvid("ve0", 10).await?;
    conn.del_bridge_vlan("ve0", 1).await?;
    let port = |vid: u64| vlan_flags(&ns, "ve0", vid);
    assert!(
        port(10).is_some_and(|f| f.iter().any(|f| f == "PVID")) && port(1).is_none(),
        "ve0 has VLAN 10 as its PVID and not VLAN 1: {:?} {:?}",
        port(10),
        port(1)
    );
    assert!(has("PVID", 10), "and the bridge's own VLAN 10 is as it was");
    Ok(())
}

/// The IPv4 addresses of `dev` as `(local, peer or itself)`.
fn v4_addresses(ns: &TestNamespace, dev: &str) -> Vec<(String, String)> {
    let links = items(&ip_json(ns, &["-4", "addr", "show", "dev", dev]).expect("ip addr show"));
    links
        .iter()
        .flat_map(|l| items(&l["addr_info"]))
        .map(|a| {
            let local = text(&a["local"]);
            let peer = a.get("address").map_or_else(|| local.clone(), text);
            (local, peer)
        })
        .collect()
}

/// Whether IPv4 `promote_secondaries` is off in `ns` for a device that
/// declares its own as 0 (`secondary_dev`). The setting is `all || device`.
/// A new namespace copies `all` from the host's (`devconf_inherit_init_net`
/// 0), and a host may have it on: it is turned off where /proc/sys can be
/// written. `false`, with the skip printed, where it cannot; the CI lane's
/// skip ledger lists none of these tests.
fn promote_secondaries_is_off(ns: &TestNamespace) -> nlink::Result<bool> {
    let all = "/proc/sys/net/ipv4/conf/all/promote_secondaries";
    if ns.exec("cat", &[all])?.trim() != "0" {
        let _ = ns.exec("sh", &["-c", &format!("echo 0 > {all}")]);
    }
    let now = ns.exec("cat", &[all])?;
    if now.trim() != "0" {
        eprintln!(
            "Skipping test: net.ipv4.conf.all.promote_secondaries is {} in a new namespace",
            now.trim()
        );
        return Ok(false);
    }
    Ok(true)
}

/// The dummy `d1`, up, with `promote_secondaries` off: declared through
/// netlink, since /proc/sys is read-only in some lanes.
fn secondary_dev() -> NetworkConfig {
    NetworkConfig::new().link("d1", |l| {
        l.dummy().up().ipv4_conf(Ipv4Devconf::PromoteSecondaries, 0)
    })
}

/// #931: replacing an IPv4 address with another in its subnet leaves the
/// new one in place where `promote_secondaries` is off (the kernel's
/// default; systemd turns it on). The plan added the new address, which made
/// it a secondary of the old one, and then deleted the old one, which took
/// the new one with it.
#[tokio::test]
async fn replacing_an_ipv4_address_in_its_subnet_leaves_the_new_address() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-secondary")?;
    let conn = ns.connection()?;
    if !promote_secondaries_is_off(&ns)? {
        return Ok(());
    }
    let declare = |address: &str| {
        secondary_dev()
            .address("d1", address)
            .expect("a valid address")
    };
    let a = declare("10.1.0.1/24");
    let b = declare("10.1.0.2/24");
    assert!(a.apply(&conn).await?.is_success(), "A applies");
    let own = ns.exec(
        "cat",
        &["/proc/sys/net/ipv4/conf/d1/promote_secondaries"],
    )?;
    assert_eq!(own.trim(), "0", "the declared devconf reached the device");
    assert_eq!(v4_addresses(&ns, "d1").len(), 1, "A's address is on d1");

    let plan = b
        .diff_with_options(&conn, PlanOptions::default().previous(a.clone()))
        .await?;
    let applied = plan.apply(&conn, ExecOptions::default()).await?;
    assert!(
        applied.is_success(),
        "the plan from A to B applies: {}",
        applied.summary_text()
    );

    let now = v4_addresses(&ns, "d1");
    assert!(
        now.iter().any(|(local, _)| local == "10.1.0.2") && now.len() == 1,
        "d1 has 10.1.0.2 and nothing else after A -> B (it has {now:?})"
    );
    let after = b
        .diff_with_options(&conn, PlanOptions::default().previous(a.clone()))
        .await?;
    assert!(after.is_empty(), "and B has converged:\n{after}");

    // The undo is the same shape the other way round: add A's address, a
    // secondary of B's now, then delete B's.
    let undone = applied.undo().apply(&conn, ExecOptions::default()).await?;
    assert!(undone.is_success(), "the undo applies: {}", undone.summary_text());
    let now = v4_addresses(&ns, "d1");
    assert!(
        now.iter().any(|(local, _)| local == "10.1.0.1") && now.len() == 1,
        "d1 has 10.1.0.1 and nothing else after the undo (it has {now:?})"
    );
    Ok(())
}

/// The locals of `dev`'s IPv4 addresses, sorted.
fn v4_locals(ns: &TestNamespace, dev: &str) -> Vec<String> {
    let mut locals: Vec<String> = v4_addresses(ns, dev).into_iter().map(|(local, _)| local).collect();
    locals.sort();
    locals
}

/// #931: the routes go with the addresses. A device's last IPv4 address
/// takes every route through it (`fib_disable_ip`), so the same A -> B left
/// a host without its default route. Each step converges in one apply and
/// keeps the routes it declares: a default route, one with a metric, and
/// one in another table.
#[tokio::test]
async fn replacing_an_ipv4_address_in_its_subnet_keeps_the_devices_routes() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-secroute")?;
    if !promote_secondaries_is_off(&ns)? {
        return Ok(());
    }
    let declare = |address: &str| {
        secondary_dev()
            .address("d1", address)
            .expect("a valid address")
            .route("0.0.0.0/0", |r| r.via("10.1.0.254").dev("d1"))
            .expect("a valid route")
            .route("10.7.0.0/16", |r| r.via("10.1.0.254").dev("d1").metric(5))
            .expect("a valid route")
            .route("10.9.0.0/16", |r| r.dev("d1").table(100))
            .expect("a valid route")
    };
    let steps = [declare("10.1.0.1/24"), declare("10.1.0.2/24"), declare("10.1.0.1/24")];
    crate::common::converge::assert_transition_with_previous(&ns, &steps, async |i, _conn| {
        let want = if i == 1 { "10.1.0.2" } else { "10.1.0.1" };
        let have = v4_locals(&ns, "d1");
        if have != [want] {
            return Err(format!("step {}: d1 has {have:?}, not {want} alone", i + 1));
        }
        for (what, args) in [
            ("the default route", &["-4", "route", "show", "default"][..]),
            ("10.7.0.0/16", &["-4", "route", "show", "10.7.0.0/16"][..]),
            ("10.9.0.0/16 in table 100", &["-4", "route", "show", "table", "100"][..]),
        ] {
            let routes = items(&ip_json(&ns, args)?);
            if !routes.iter().any(|r| r["dev"] == "d1") {
                return Err(format!("step {}: {what} is gone: {routes:?}", i + 1));
            }
        }
        Ok(())
    })
    .await
}

/// #931: a declared secondary outlives its primary. Removing the primary
/// from the config removed its secondaries from the kernel, and the route
/// that preferred one as its source; recreating the primary for a new label
/// did the same.
#[tokio::test]
async fn removing_or_recreating_a_primary_address_keeps_its_declared_secondaries() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-seckeep")?;
    if !promote_secondaries_is_off(&ns)? {
        return Ok(());
    }
    // 192.0.2.1 keeps the device from being emptied: only the secondaries
    // and the route that prefers one are at stake here.
    let declare = |primary: Option<Option<&str>>| {
        let cfg = secondary_dev().address("d1", "192.0.2.1/24").expect("a valid address");
        let cfg = match primary {
            None => cfg,
            Some(None) => cfg.address("d1", "10.1.0.1/24").expect("a valid address"),
            Some(Some(label)) => cfg
                .address_with("d1", "10.1.0.1/24", |a| a.label(label))
                .expect("a valid address"),
        };
        cfg.address("d1", "10.1.0.2/24")
            .expect("a valid address")
            .address_with("d1", "10.1.0.3/24", |a| a.label("d1:x"))
            .expect("a valid address")
            .route("10.7.0.0/16", |r| r.via("192.0.2.254").dev("d1").src("10.1.0.3"))
            .expect("a valid route")
    };
    let steps = [
        declare(Some(None)),
        // Recreated: only a delete and an add change an IPv4 label.
        declare(Some(Some("d1:p"))),
        // Removed.
        declare(None),
        declare(Some(None)),
    ];
    crate::common::converge::assert_transition_with_previous(&ns, &steps, async |i, _conn| {
        let mut want = vec!["10.1.0.2", "10.1.0.3", "192.0.2.1"];
        if i != 2 {
            want.insert(0, "10.1.0.1");
        }
        let have = v4_locals(&ns, "d1");
        if have != want {
            return Err(format!("step {}: d1 has {have:?}, not {want:?}", i + 1));
        }
        let addrs = ip_json(&ns, &["-4", "addr", "show", "dev", "d1"])?;
        let label = |local: &str| {
            items(&addrs)
                .iter()
                .flat_map(|l| items(&l["addr_info"]))
                .find(|a| a["local"] == local)
                .map(|a| text(&a["label"]))
        };
        if label("10.1.0.3").as_deref() != Some("d1:x") {
            return Err(format!("step {}: 10.1.0.3 lost its label: {addrs}", i + 1));
        }
        if i == 1 && label("10.1.0.1").as_deref() != Some("d1:p") {
            return Err(format!("step 2: 10.1.0.1 is not labelled d1:p: {addrs}"));
        }
        let routes = items(&ip_json(&ns, &["-4", "route", "show", "10.7.0.0/16"])?);
        if !routes.iter().any(|r| r["prefsrc"] == "10.1.0.3") {
            return Err(format!("step {}: the route from 10.1.0.3 is gone: {routes:?}", i + 1));
        }
        Ok(())
    })
    .await
}

/// #932: a point-to-point address is found, and deleted, by its local
/// address. `IFA_ADDRESS` is the peer on such an address, and both calls
/// used it as the local one.
#[tokio::test]
async fn a_point_to_point_address_is_found_and_deleted_by_its_local_address() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-ptp")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "up"],
            &["addr", "add", "10.0.0.1", "peer", "10.0.0.2", "dev", "d0"],
            &["addr", "add", "192.0.2.1/24", "dev", "d0"],
        ],
    )?;
    let local: IpAddr = "10.0.0.1".parse().expect("an address");

    let found = conn.get_address_by_ip(local).await?;
    assert!(
        found.is_some(),
        "get_address_by_ip finds a point-to-point address by its local address"
    );
    let peer: IpAddr = "10.0.0.2".parse().expect("an address");
    assert!(
        conn.get_address_by_ip(peer).await?.is_none(),
        "and not by its peer, which is another host's address"
    );

    let deleted = conn.del_address("d0", local, 32).await;
    let left = v4_addresses(&ns, "d0");
    assert!(
        left.iter().any(|(local, _)| local == "192.0.2.1"),
        "the other address on d0 is not what the delete named: {left:?}"
    );
    assert!(
        deleted.is_ok() && !left.iter().any(|(local, _)| local == "10.0.0.1"),
        "del_address removes a point-to-point address named by its local address (got {}, left {left:?})",
        said(&deleted)
    );
    Ok(())
}

/// #932, in each family and through every delete: an address added with a
/// peer is found by its local address, deleted by it, and flushed; two that
/// share a local address are told apart by the peer, not guessed at.
#[tokio::test]
async fn point_to_point_addresses_are_known_by_their_local_address() -> nlink::Result<()> {
    use nlink::netlink::addr::{Ipv4Address, Ipv6Address};
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-ptp2")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[&["link", "add", "d0", "type", "dummy"], &["link", "set", "d0", "up"]],
    )?;
    let v4 = |last: u8| Ipv4Addr::new(10, 0, 0, last);
    let v6 = |last: u16| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
    let seed = async || -> nlink::Result<()> {
        conn.add_address(Ipv4Address::new("d0", v4(1), 32).peer(v4(2))).await?;
        conn.add_address(Ipv6Address::new("d0", v6(1), 128).peer(v6(2)).nodad()).await?;
        // What must survive a delete of the others.
        conn.add_address(Ipv4Address::new("d0", Ipv4Addr::new(192, 0, 2, 1), 24)).await?;
        conn.add_address(Ipv6Address::new("d0", v6(0x99), 64).nodad()).await
    };
    let locals = |family: &str| -> Vec<String> {
        let links = items(&ip_json(&ns, &[family, "addr", "show", "dev", "d0", "scope", "global"]).expect("ip addr"));
        // `ip` prints `{}` for an address the scope filter leaves out.
        let mut all: Vec<String> = links
            .iter()
            .flat_map(|l| items(&l["addr_info"]))
            .filter_map(|a| a.get("local").map(text))
            .collect();
        all.sort();
        all
    };

    seed().await?;
    assert_eq!(locals("-4"), ["10.0.0.1", "192.0.2.1"], "seeded");
    assert_eq!(locals("-6"), ["2001:db8::1", "2001:db8::99"], "seeded");
    for (local, peer) in [(IpAddr::V4(v4(1)), IpAddr::V4(v4(2))), (IpAddr::V6(v6(1)), IpAddr::V6(v6(2)))] {
        let found = conn.get_address_by_ip(local).await?;
        assert!(
            found.as_ref().is_some_and(|a| a.peer() == Some(&peer)),
            "{local} is found, with its peer {peer}: {found:?}"
        );
        assert!(conn.get_address_by_ip(peer).await?.is_none(), "{peer} is not d0's address");
    }

    // By the local address, through the bare delete and the `if_exists` one.
    conn.del_address("d0", IpAddr::V6(v6(1)), 128).await?;
    assert!(
        conn.del_address_if_exists("d0", IpAddr::V4(v4(1)), 32).await?,
        "a point-to-point address that is there is deleted, not reported absent"
    );
    assert_eq!(locals("-4"), ["192.0.2.1"]);
    assert_eq!(locals("-6"), ["2001:db8::99"]);
    assert!(
        !conn.del_address_if_exists("d0", IpAddr::V4(v4(1)), 32).await?,
        "and one that is gone still reads as absent"
    );

    // Two with one local address: the delete does not pick one.
    conn.add_address(Ipv4Address::new("d0", v4(1), 32).peer(v4(2))).await?;
    conn.add_address(Ipv4Address::new("d0", v4(1), 32).peer(v4(3))).await?;
    let ambiguous = conn.del_address("d0", IpAddr::V4(v4(1)), 32).await;
    assert!(
        ambiguous.as_ref().is_err_and(|e| e.to_string().contains("10.0.0.2, 10.0.0.3")),
        "a local address two point-to-point addresses share: {}",
        said(&ambiguous)
    );
    assert_eq!(locals("-4"), ["10.0.0.1", "10.0.0.1", "192.0.2.1"], "nothing was deleted");
    conn.del_address_config(Ipv4Address::new("d0", v4(1), 32).peer(v4(3))).await?;
    let left = v4_addresses(&ns, "d0");
    assert!(
        left.contains(&("10.0.0.1".to_string(), "10.0.0.2".to_string())) && left.len() == 2,
        "the one named by its peer went: {left:?}"
    );

    // A flush takes them all.
    conn.add_address(Ipv6Address::new("d0", v6(1), 128).peer(v6(2)).nodad()).await?;
    conn.flush_addresses("d0").await?;
    assert_eq!((locals("-4"), locals("-6")), (vec![], vec![]), "flushed");
    Ok(())
}

/// #933: `del_route_v4` deletes the route to a destination whatever its
/// scope and protocol, as `ip route del <dst>` does. It sent its add-time
/// defaults (scope link, proto boot) as match keys.
#[tokio::test]
async fn del_route_v4_removes_a_gateway_route_and_a_static_route() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-delroute")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "up"],
            &["addr", "add", "192.0.2.1/24", "dev", "d0"],
            &[
                "route",
                "add",
                "10.9.0.0/16",
                "via",
                "192.0.2.254",
                "dev",
                "d0",
            ],
            &[
                "route",
                "add",
                "10.8.0.0/16",
                "dev",
                "d0",
                "proto",
                "static",
            ],
            &["route", "add", "10.6.0.0/16", "dev", "d0"],
        ],
    )?;
    let has = |dst: &str| {
        items(&ip_json(&ns, &["route", "show"]).expect("ip route show"))
            .iter()
            .any(|r| text(&r["dst"]) == dst)
    };
    assert!(has("10.9.0.0/16") && has("10.8.0.0/16") && has("10.6.0.0/16"));

    let via = conn.del_route_v4(Ipv4Addr::new(10, 9, 0, 0), 16).await;
    let stat = conn.del_route_v4(Ipv4Addr::new(10, 8, 0, 0), 16).await;

    assert!(
        has("10.6.0.0/16"),
        "the route no delete named is still there"
    );
    assert!(
        via.is_ok() && !has("10.9.0.0/16"),
        "del_route_v4 removes a route through a gateway (got {})",
        said(&via)
    );
    assert!(
        stat.is_ok() && !has("10.8.0.0/16"),
        "del_route_v4 removes a `proto static` route (got {})",
        said(&stat)
    );
    Ok(())
}

/// #933, for the rest of the deletes: IPv6 routes another protocol
/// installed, a blackhole, the `if_exists` forms (which reported such a
/// route absent and left it), and a config that names a gateway or a
/// protocol and must take that route and no other.
#[tokio::test]
async fn a_route_delete_matches_what_it_names_and_nothing_it_does_not() -> nlink::Result<()> {
    use nlink::netlink::route::Ipv4Route;
    use nlink::netlink::types::route::RouteProtocol;
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-delroute2")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "up"],
            &["addr", "add", "192.0.2.1/24", "dev", "d0"],
            &["addr", "add", "2001:db8::1/64", "dev", "d0", "nodad"],
            &["-6", "route", "add", "2001:db8:8::/48", "dev", "d0", "proto", "static"],
            &["-6", "route", "add", "2001:db8:9::/48", "via", "2001:db8::fe", "proto", "ra"],
            &["-6", "route", "add", "2001:db8:6::/48", "dev", "d0"],
            &["route", "add", "blackhole", "10.5.0.0/16", "proto", "static"],
            &["route", "add", "10.4.0.0/16", "via", "192.0.2.254", "proto", "dhcp"],
            // One destination, three routes: what a delete names picks one.
            &["route", "add", "10.3.0.0/16", "via", "192.0.2.253", "metric", "10", "proto", "static"],
            &["route", "add", "10.3.0.0/16", "via", "192.0.2.254", "metric", "20", "proto", "static"],
            &["route", "add", "10.3.0.0/16", "via", "192.0.2.254", "metric", "30", "proto", "dhcp"],
            &["route", "add", "10.6.0.0/16", "dev", "d0"],
        ],
    )?;
    let routes = |family: &str, dst: &str| -> Vec<String> {
        items(&ip_json(&ns, &[family, "route", "show", dst]).expect("ip route show"))
            .iter()
            .map(|r| format!("{} {}", text(&r["gateway"]), text(&r["metric"])))
            .collect()
    };
    let v6 = |a: u16| Ipv6Addr::new(0x2001, 0xdb8, a, 0, 0, 0, 0, 0);

    conn.del_route_v6(v6(8), 48).await?;
    assert!(conn.del_route_v6_if_exists(v6(9), 48).await?, "the `proto ra` route was there");
    assert!(routes("-6", "2001:db8:8::/48").is_empty() && routes("-6", "2001:db8:9::/48").is_empty());
    assert!(!conn.del_route_v6_if_exists(v6(9), 48).await?, "and is gone now");
    assert_eq!(routes("-6", "2001:db8:6::/48").len(), 1, "the IPv6 route no delete named");

    assert!(conn.del_route_v4_if_exists(Ipv4Addr::new(10, 5, 0, 0), 16).await?, "the blackhole");
    assert!(conn.del_route_v4_if_exists(Ipv4Addr::new(10, 4, 0, 0), 16).await?, "the dhcp route");
    assert!(routes("-4", "10.5.0.0/16").is_empty() && routes("-4", "10.4.0.0/16").is_empty());

    // A gateway names the second and third; a protocol with it, the third.
    let dst = || Ipv4Route::new(Ipv4Addr::new(10, 3, 0, 0), 16);
    let gw = Ipv4Addr::new(192, 0, 2, 254);
    conn.del_route(dst().gateway(gw).protocol(RouteProtocol::Dhcp)).await?;
    assert_eq!(routes("-4", "10.3.0.0/16"), ["192.0.2.253 10", "192.0.2.254 20"]);
    conn.del_route(dst().gateway(gw)).await?;
    assert_eq!(routes("-4", "10.3.0.0/16"), ["192.0.2.253 10"]);
    // A protocol the last one does not have matches nothing.
    let other = conn.del_route_if_exists(dst().protocol(RouteProtocol::Dhcp)).await?;
    assert!(!other, "no dhcp route to 10.3.0.0/16 is left");
    assert_eq!(routes("-4", "10.3.0.0/16"), ["192.0.2.253 10"]);
    conn.del_route(dst().metric(10)).await?;
    assert!(routes("-4", "10.3.0.0/16").is_empty());

    assert_eq!(routes("-4", "10.6.0.0/16").len(), 1, "the IPv4 route no delete named");
    Ok(())
}

/// #934, with `verify`: the diff after an apply that went on past a failed
/// step is never empty, and the reconcile answered with that, "did not
/// converge", in place of the step and its errno.
#[tokio::test]
async fn a_verified_reconcile_still_reports_the_step_it_went_on_past() -> nlink::Result<()> {
    use nlink::netlink::config::ApplyOptions;
    use nlink::reconcile::ReconcileOptions;
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-reconverify")?;
    let conn = ns.connection()?;
    let cfg = NetworkConfig::new()
        .link("d0", |l| l.dummy().up())
        .address("d0", "192.0.2.1/24")
        .expect("a valid address")
        .route("10.9.0.0/16", |r| r.via("198.51.100.1"))
        .expect("a valid route")
        .route("10.7.0.0/16", |r| r.via("192.0.2.254"))
        .expect("a valid route");
    let options = ReconcileOptions::new().with_backoff(std::time::Duration::from_millis(1));
    let apply = ApplyOptions::default().with_continue_on_error(true).with_verify(true);

    let report = cfg.apply_reconcile_with_options(&conn, options, apply.clone()).await;
    let report = report.unwrap_or_else(|e| panic!("the failed step is in the report, not lost in {e}"));
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    assert_eq!(report.errors[0].errno, Some(libc::ENETUNREACH), "{}", report.errors[0]);
    assert!(!report.is_success());

    // Without `continue_on_error` nothing changes: the step is the error.
    let stopped = cfg
        .apply_reconcile_with_options(&conn, options, ApplyOptions::default().with_verify(true))
        .await
        .expect_err("the unreachable gateway stops the apply");
    assert_eq!(stopped.errno(), Some(libc::ENETUNREACH), "{stopped}");
    Ok(())
}

/// #934: a reconcile told to go on past a failed step says which step
/// failed. `apply_reconcile_with_options` kept only the count of changes
/// from each apply, so with `continue_on_error` it returned `Ok` and a
/// report with nothing in it about the route it could not install.
#[cfg(feature = "serde")]
#[tokio::test]
async fn a_reconcile_that_goes_on_past_a_failed_step_reports_the_step() -> nlink::Result<()> {
    use nlink::netlink::config::ApplyOptions;
    use nlink::reconcile::ReconcileOptions;
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-reconerr")?;
    let conn = ns.connection()?;
    // The second route's gateway is on no network d0 reaches.
    let cfg = NetworkConfig::new()
        .link("d0", |l| l.dummy().up())
        .address("d0", "192.0.2.1/24")
        .expect("a valid address")
        .route("10.8.0.0/16", |r| r.dev("d0"))
        .expect("a valid route")
        .route("10.9.0.0/16", |r| r.via("198.51.100.1"))
        .expect("a valid route")
        .route("10.7.0.0/16", |r| r.via("192.0.2.254"))
        .expect("a valid route");
    let options = ReconcileOptions::new().with_backoff(std::time::Duration::from_millis(1));

    let report = cfg
        .apply_reconcile_with_options(
            &conn,
            options,
            ApplyOptions::default().with_continue_on_error(true),
        )
        .await;

    // The steps before and after the failed one ran.
    let has = |dst: &str| !items(&ip_json(&ns, &["route", "show", dst]).expect("ip route")).is_empty();
    assert_eq!(v4_locals(&ns, "d0"), ["192.0.2.1"], "the address was added");
    assert!(has("10.8.0.0/16") && has("10.7.0.0/16"), "the routes around the bad one were added");
    assert!(!has("10.9.0.0/16"), "the route through an unreachable gateway was not");

    // Red against the unfixed reconcile, which answered `Ok` with a report
    // that had no `errors` at all.
    let reported = match &report {
        Err(_) => true,
        Ok(report) => serde_json::to_value(report).expect("a report serializes")["errors"]
            .as_array()
            .is_some_and(|errors| !errors.is_empty()),
    };
    assert!(
        reported,
        "the reconcile reports the route it could not install (got {report:?})"
    );

    // What it says: the step, the errno, and that this was not a success.
    let report = report?;
    assert!(!report.is_success() && !report.is_noop());
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    let failed = &report.errors[0];
    assert!(failed.operation.contains("10.9.0.0/16"), "{failed}");
    assert_eq!(failed.errno, Some(libc::ENETUNREACH), "{failed}");
    assert_eq!(failed.kind, nlink::ErrorKind::NetworkUnreachable);
    // Not transient, so not tried again.
    assert_eq!(report.attempts, 1);

    // A second reconcile has only the bad route left to do, and says so
    // again; without `continue_on_error` the same step is the error.
    let again = cfg
        .apply_reconcile_with_options(
            &conn,
            options,
            ApplyOptions::default().with_continue_on_error(true),
        )
        .await?;
    assert_eq!((again.changes_made, again.errors.len()), (0, 1), "{again:?}");
    let stopped = cfg
        .apply_reconcile(&conn, options)
        .await
        .expect_err("the route still cannot be installed");
    assert!(stopped.is_network_unreachable(), "{stopped}");
    Ok(())
}

/// A namespace for seg6local routes: a dummy with an IPv6 address, and a
/// VRF on table 100.
fn srv6_namespace(name: &str) -> nlink::Result<TestNamespace> {
    let ns = TestNamespace::new(name)?;
    ip_all(
        &ns,
        &[
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "up"],
            &["link", "add", "vrf0", "type", "vrf", "table", "100"],
            &["link", "set", "vrf0", "up"],
            &["-6", "addr", "add", "fc00::1/64", "dev", "d0"],
        ],
    )?;
    Ok(ns)
}

/// #935: every seg6local action that `ip` can install here, nlink installs
/// too, and as the same route. Seven constructors left out an attribute the
/// kernel requires, or prefixed the SRH with a mode word only `seg6` encap
/// has.
///
/// `ip` goes first, on its own SID, and decides whether the action can be
/// installed in this environment at all (End.DT4 and End.DT46 need
/// `net.vrf.strict_mode`, which a read-only /proc/sys cannot set). Then
/// the two routes are compared twice: as `ip -6 -d route show` prints
/// them, and as `get_srv6_local_routes` reads them.
#[tokio::test]
async fn every_seg6local_action_ip_installs_nlink_installs_too() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "vrf");
    let ns = srv6_namespace("rg-seg6local")?;
    let conn = ns.connection()?;
    ns.exec_ignore("sh", &["-c", "echo 1 > /proc/sys/net/vrf/strict_mode"]);

    let sid = |n: u16| Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 1, n);
    let seg: Ipv6Addr = "fc00::99".parse().expect("an address");
    let seg2: Ipv6Addr = "fc00::98".parse().expect("an address");
    let nh6: Ipv6Addr = "fc00::fe".parse().expect("an address");
    let cases: Vec<(&str, &[&str], Srv6LocalBuilder)> = vec![
        (
            "End.DX2",
            &["End.DX2", "oif", "d0", "dev", "d0"],
            Srv6LocalBuilder::end_dx2(sid(1)).dev("d0"),
        ),
        (
            "End.DX4",
            &["End.DX4", "nh4", "0.0.0.0", "dev", "d0"],
            Srv6LocalBuilder::end_dx4(sid(2)).dev("d0"),
        ),
        (
            "End.DX6",
            &["End.DX6", "nh6", "::", "dev", "d0"],
            Srv6LocalBuilder::end_dx6(sid(3)).dev("d0"),
        ),
        (
            "End.DT4",
            &["End.DT4", "vrftable", "100", "dev", "vrf0"],
            Srv6LocalBuilder::end_dt4(sid(4), 100).dev("vrf0"),
        ),
        (
            "End.DT46",
            &["End.DT46", "vrftable", "100", "dev", "vrf0"],
            Srv6LocalBuilder::end_dt46(sid(5), 100).dev("vrf0"),
        ),
        (
            "End.B6",
            &["End.B6", "srh", "segs", "fc00::99", "dev", "d0"],
            Srv6LocalBuilder::end_b6(sid(6), &[seg]).dev("d0"),
        ),
        (
            "End.B6.Encaps",
            &["End.B6.Encaps", "srh", "segs", "fc00::99", "dev", "d0"],
            Srv6LocalBuilder::end_b6_encaps(sid(7), &[seg]).dev("d0"),
        ),
        // Two segments: the order, and where the spare slot goes.
        (
            "End.B6 with two segments",
            &["End.B6", "srh", "segs", "fc00::99,fc00::98", "dev", "d0"],
            Srv6LocalBuilder::end_b6(sid(8), &[seg, seg2]).dev("d0"),
        ),
        (
            "End.B6.Encaps with two segments",
            &["End.B6.Encaps", "srh", "segs", "fc00::99,fc00::98", "dev", "d0"],
            Srv6LocalBuilder::end_b6_encaps(sid(9), &[seg, seg2]).dev("d0"),
        ),
        // The five that installed before, held to the same comparison.
        ("End", &["End", "dev", "d0"], Srv6LocalBuilder::end(sid(10)).dev("d0")),
        (
            "End.X",
            &["End.X", "nh6", "fc00::fe", "dev", "d0"],
            Srv6LocalBuilder::end_x(sid(11), nh6).dev("d0"),
        ),
        (
            "End.T",
            &["End.T", "table", "100", "dev", "d0"],
            Srv6LocalBuilder::end_t(sid(12), 100).dev("d0"),
        ),
        (
            "End.DX4 with a nexthop",
            &["End.DX4", "nh4", "192.0.2.9", "dev", "d0"],
            Srv6LocalBuilder::end_dx4_via(sid(13), Ipv4Addr::new(192, 0, 2, 9)).dev("d0"),
        ),
        (
            "End.DX6 with a nexthop",
            &["End.DX6", "nh6", "fc00::fe", "dev", "d0"],
            Srv6LocalBuilder::end_dx6_via(sid(14), nh6).dev("d0"),
        ),
        (
            "End.DT6",
            &["End.DT6", "table", "100", "dev", "d0"],
            Srv6LocalBuilder::end_dt6(sid(15), 100).dev("d0"),
        ),
    ];
    // A route as `ip` prints it, without its SID.
    let shown = |sid: &str| -> String {
        let route = ns
            .exec("ip", &["-6", "-d", "route", "show", sid])
            .expect("ip route show");
        route.split_whitespace().filter(|word| *word != sid).collect::<Vec<_>>().join(" ")
    };
    let mut compared = 0;
    let mut wrong = Vec::new();
    for (n, (action, ip_words, builder)) in cases.into_iter().enumerate() {
        let n = n as u16 + 1;
        let (ip_sid, nlink_sid) = (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 2, n), sid(n));
        let ip_dst = format!("{ip_sid}/128");
        let mut args = vec![
            "-6",
            "route",
            "add",
            ip_dst.as_str(),
            "encap",
            "seg6local",
            "action",
        ];
        args.extend_from_slice(ip_words);
        if let Err(e) = ns.exec("ip", &args) {
            eprintln!("{action}: ip cannot install it here, not compared: {e}");
            continue;
        }
        compared += 1;
        let installed = conn.add_srv6_local(builder).await;
        if installed.is_err() {
            wrong.push(format!(
                "{action} installs through nlink as it does through ip (got {})",
                said(&installed)
            ));
            continue;
        }
        let (by_ip, by_nlink) = (shown(&ip_sid.to_string()), shown(&nlink_sid.to_string()));
        if by_ip.is_empty() || by_ip != by_nlink {
            wrong.push(format!("{action}: ip shows its route as `{by_ip}` and nlink's as `{by_nlink}`"));
        }
        let routes = conn.get_srv6_local_routes().await?;
        let read = |sid: Ipv6Addr| routes.iter().find(|r| r.sid == sid).map(|r| format!("{:?}", r.action));
        let (by_ip, by_nlink) = (read(ip_sid), read(nlink_sid));
        if by_ip.is_none() || by_ip != by_nlink {
            wrong.push(format!("{action}: ip's route reads back as {by_ip:?} and nlink's as {by_nlink:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(
        compared >= 13,
        "ip installed {compared} of the fifteen routes; the test compared too few"
    );

    // What the kernel would refuse with a bare EINVAL is refused in words.
    let no_dev = conn.add_srv6_local(Srv6LocalBuilder::end_dx2(sid(100))).await;
    let no_segments = conn
        .replace_srv6_local(Srv6LocalBuilder::end_b6(sid(101), &[]).dev("d0"))
        .await;
    assert!(said(&no_dev).contains("End.DX2 needs the interface"), "{}", said(&no_dev));
    assert!(said(&no_segments).contains("needs at least one segment"), "{}", said(&no_segments));

    // And a SID is deleted as it was added.
    conn.del_srv6_local(sid(1)).await?;
    assert!(shown(&sid(1).to_string()).is_empty(), "End.DX2's route is gone");
    Ok(())
}

/// #935: a seg6local route `ip` installed reads back as installed. End.B6's
/// segments were read four bytes off, and End.DT4's `vrftable` not at all.
#[tokio::test]
async fn seg6local_routes_installed_by_ip_read_back_as_installed() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "vrf");
    let ns = srv6_namespace("rg-seg6read")?;
    let conn = ns.connection()?;
    ns.exec_ignore("sh", &["-c", "echo 1 > /proc/sys/net/vrf/strict_mode"]);

    ns.exec(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "fc00::2:1/128",
            "encap",
            "seg6local",
            "action",
            "End.B6",
            "srh",
            "segs",
            "fc00::99",
            "dev",
            "d0",
        ],
    )?;
    let dt4 = ns.exec(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "fc00::2:2/128",
            "encap",
            "seg6local",
            "action",
            "End.DT4",
            "vrftable",
            "100",
            "dev",
            "vrf0",
        ],
    );

    let routes = conn.get_srv6_local_routes().await?;
    let action_of = |sid: &str| {
        let sid: Ipv6Addr = sid.parse().expect("an address");
        routes
            .iter()
            .find(|r| r.sid == sid)
            .map(|r| format!("{:?}", r.action))
            .unwrap_or_default()
    };
    let b6 = action_of("fc00::2:1");
    assert_eq!(
        b6, "EndB6 { segments: [fc00::99] }",
        "End.B6 reads back with its segment, and without the spare slot"
    );
    match dt4 {
        Ok(_) => {
            let dt4 = action_of("fc00::2:2");
            assert_eq!(dt4, "EndDT4 { table: 100 }", "End.DT4 reads back with its vrftable");
        }
        Err(e) => eprintln!("End.DT4: ip cannot install it here, not compared: {e}"),
    }
    Ok(())
}

/// #935: an inline SRH carries one spare slot, which the kernel fills with
/// the packet's original destination. `ip` adds it; nlink sent the segments
/// alone, so the last one was overwritten.
#[tokio::test]
async fn an_inline_seg6_encap_carries_the_slots_ip_sends() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = srv6_namespace("rg-seg6inline")?;
    let conn = ns.connection()?;
    let seg: Ipv6Addr = "fc00::99".parse().expect("an address");

    ns.exec(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "fc00:5::/64",
            "encap",
            "seg6",
            "mode",
            "inline",
            "segs",
            "fc00::99",
            "dev",
            "d0",
        ],
    )?;
    conn.add_route(
        Ipv6Route::new("fc00:6::".parse().expect("an address"), 64)
            .dev("d0")
            .srv6_encap(Srv6Encap::inline().segment(seg)),
    )
    .await?;

    // As text: iproute2 6.1 and 6.15 print an SRH differently in JSON.
    let segs = |dst: &str| -> Vec<String> {
        let route = ns
            .exec("ip", &["-6", "-d", "route", "show", dst])
            .expect("ip route show");
        let listed = route
            .split_once('[')
            .and_then(|(_, rest)| rest.split_once(']'));
        listed.map_or_else(Vec::new, |(segs, _)| {
            segs.split_whitespace().map(str::to_string).collect()
        })
    };
    let (by_ip, by_nlink) = (segs("fc00:5::/64"), segs("fc00:6::/64"));
    assert!(!by_ip.is_empty(), "ip's route lists its segments");
    assert!(
        by_nlink == by_ip,
        "the inline SRH nlink sends has the slots ip sends (ip {by_ip:?}, nlink {by_nlink:?})"
    );

    // Two segments, in every mode `ip` and the kernel both know here: the
    // order of the slots, and the spare one in inline mode alone.
    let seg2: Ipv6Addr = "fc00::98".parse().expect("an address");
    let modes = [
        ("inline", Srv6Encap::inline()),
        ("encap", Srv6Encap::encap()),
        ("encap.red", Srv6Encap::encap().mode(Srv6Mode::EncapRed)),
    ];
    let mut compared = 0;
    for (n, (mode, encap)) in modes.into_iter().enumerate() {
        let (ip_dst, nlink_dst) = (format!("fc00:{}::/64", 0x10 + n), format!("fc00:{}::/64", 0x20 + n));
        let by_ip = ns.exec(
            "ip",
            &[
                "-6", "route", "add", &ip_dst, "encap", "seg6", "mode", mode, "segs", "fc00::99,fc00::98", "dev",
                "d0",
            ],
        );
        if let Err(e) = by_ip {
            eprintln!("mode {mode}: ip cannot install it here, not compared: {e}");
            continue;
        }
        compared += 1;
        let prefix: Ipv6Addr = nlink_dst.trim_end_matches("/64").parse().expect("an address");
        conn.add_route(
            Ipv6Route::new(prefix, 64)
                .dev("d0")
                .srv6_encap(encap.segment(seg).segment(seg2)),
        )
        .await?;
        let (by_ip, by_nlink) = (segs(&ip_dst), segs(&nlink_dst));
        assert_eq!(by_nlink, by_ip, "mode {mode}: the slots nlink sends are the ones ip sends");
        assert!(by_ip.len() >= 2, "mode {mode}: ip's route lists its segments ({by_ip:?})");
    }
    assert!(compared >= 2, "ip installed {compared} of the three modes");
    Ok(())
}

/// #936: `get_vlan_tunnels` reads a port's VLAN-to-VNI mappings. It sent a
/// single-link `RTM_GETLINK`, whose reply has no bridge `IFLA_AF_SPEC`,
/// and walked the reply's `ifinfomsg` as attributes: always `[]`.
#[tokio::test]
async fn a_ports_vlan_tunnel_mappings_are_read_back() -> nlink::Result<()> {
    use nlink::netlink::bridge_vlan::BridgeVlanTunnelBuilder;
    require_root!();
    nlink::require_modules!("bridge", "vxlan", "dummy");
    let ns = TestNamespace::new("rg-vtun")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[
            &["link", "add", "br0", "type", "bridge", "vlan_filtering", "1"],
            &["link", "add", "vx0", "type", "vxlan", "external", "dstport", "4789"],
            &["link", "set", "vx0", "master", "br0"],
            &["link", "set", "vx0", "type", "bridge_slave", "vlan_tunnel", "on"],
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "master", "br0"],
        ],
    )?;
    for vid in ["10", "20-22"] {
        ns.exec("bridge", &["vlan", "add", "dev", "vx0", "vid", vid])?;
    }
    // One mapping through `bridge`, a range through nlink.
    ns.exec(
        "bridge",
        &["vlan", "add", "dev", "vx0", "vid", "10", "tunnel_info", "id", "1010"],
    )?;
    conn.add_vlan_tunnel(BridgeVlanTunnelBuilder::new(20, 2020).dev("vx0").range(22))
        .await?;
    let shown = ns.exec("bridge", &["vlan", "tunnelshow", "dev", "vx0"])?;
    assert!(
        shown.contains("1010") && shown.contains("2020-2022"),
        "bridge shows both mappings: {shown}"
    );

    let mut read: Vec<(u16, u32)> = conn
        .get_vlan_tunnels("vx0")
        .await?
        .iter()
        .map(|t| (t.vid, t.tunnel_id))
        .collect();
    read.sort_unstable();
    assert_eq!(
        read,
        [(10, 1010), (20, 2020), (21, 2021), (22, 2022)],
        "get_vlan_tunnels reads the mappings `bridge vlan tunnelshow` shows"
    );
    let vx0 = conn.get_link_by_name("vx0").await?.expect("vx0 exists").ifindex();
    let by_index = conn.get_vlan_tunnels_by_index(vx0).await?;
    assert_eq!(by_index.len(), 4);
    assert!(by_index.iter().all(|t| t.ifindex == vx0));
    // Another port's are not this port's.
    assert!(conn.get_vlan_tunnels("d0").await?.is_empty());

    conn.del_vlan_tunnel("vx0", 10).await?;
    let left: Vec<u16> = conn.get_vlan_tunnels("vx0").await?.iter().map(|t| t.vid).collect();
    assert_eq!(left, [20, 21, 22]);
    Ok(())
}

/// The FDB entries `bridge -j fdb show dev` lists for `mac`: each as its
/// master (or `-`), its state and its flags. The bridge keeps one per VLAN
/// the port is in; they are listed once.
fn fdb_of(ns: &TestNamespace, dev: &str, mac: &str) -> Vec<String> {
    let shown = ns
        .exec("bridge", &["-j", "fdb", "show", "dev", dev])
        .expect("bridge fdb show");
    let shown: Value = serde_json::from_str(&shown).expect("bridge prints JSON");
    let mut entries: Vec<String> = items(&shown)
        .iter()
        .filter(|e| text(&e["mac"]) == mac)
        .map(|e| {
            let flags: Vec<String> = items(&e["flags"]).iter().map(text).collect();
            let master = e.get("master").map_or_else(|| "-".to_string(), text);
            format!("{master} {} [{}]", text(&e["state"]), flags.join(","))
        })
        .collect();
    entries.sort();
    entries.dedup();
    entries
}

/// #936: an FDB entry for a bridge port goes to the bridge whatever flags
/// it has. `FdbEntryBuilder` never set `NTF_MASTER`: with `sticky` or
/// `extern_learn` the flags were non-zero and named no table, which the
/// kernel answers `EOPNOTSUPP`, and `.master("br0").self_()` reached the
/// device's own table alone.
#[tokio::test]
async fn an_fdb_entry_with_a_flag_goes_to_the_ports_bridge() -> nlink::Result<()> {
    use nlink::FdbEntryBuilder;
    require_root!();
    nlink::require_modules!("bridge", "dummy");
    let ns = TestNamespace::new("rg-fdbmaster")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[
            &["link", "add", "br0", "type", "bridge"],
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "master", "br0"],
            &["link", "set", "br0", "up"],
            &["link", "set", "d0", "up"],
        ],
    )?;
    let mac = |n: u8| [0x02, 0, 0, 0, 0, n];
    let name = |n: u8| format!("02:00:00:00:00:{n:02x}");

    let sticky = conn.add_fdb(FdbEntryBuilder::new(mac(1)).dev("d0").static_().sticky()).await;
    assert!(sticky.is_ok(), "a sticky entry on a port is added (got {})", said(&sticky));
    assert_eq!(fdb_of(&ns, "d0", &name(1)), ["br0 static [sticky]"]);

    let learned = conn
        .add_fdb(FdbEntryBuilder::new(mac(2)).dev("d0").static_().extern_learn())
        .await;
    assert!(learned.is_ok(), "an externally learned entry is added (got {})", said(&learned));
    // As `bridge` adds one: the kernel keeps no state for it.
    ns.exec(
        "bridge",
        &["fdb", "add", &name(6), "dev", "d0", "master", "static", "extern_learn"],
    )?;
    assert_eq!(fdb_of(&ns, "d0", &name(2)), ["br0  [extern_learn]"]);
    assert_eq!(fdb_of(&ns, "d0", &name(2)), fdb_of(&ns, "d0", &name(6)));

    // With no flag at all, as before.
    conn.add_fdb(FdbEntryBuilder::new(mac(3)).dev("d0").static_()).await?;
    assert_eq!(fdb_of(&ns, "d0", &name(3)), ["br0 static []"]);

    // Both tables, as `bridge fdb add … master self`.
    conn.add_fdb(FdbEntryBuilder::new(mac(4)).dev("d0").master("br0").self_()).await?;
    assert_eq!(fdb_of(&ns, "d0", &name(4)), ["- permanent [self]", "br0 permanent []"]);
    // The device's own table alone.
    conn.add_fdb(FdbEntryBuilder::new(mac(5)).dev("d0").self_()).await?;
    assert_eq!(fdb_of(&ns, "d0", &name(5)), ["- permanent [self]"]);

    // And a delete takes what the same builder added, and nothing else.
    conn.del_fdb_entry(FdbEntryBuilder::new(mac(4)).dev("d0").master("br0").self_()).await?;
    assert!(fdb_of(&ns, "d0", &name(4)).is_empty(), "{:?}", fdb_of(&ns, "d0", &name(4)));
    conn.del_fdb_entry(FdbEntryBuilder::new(mac(1)).dev("d0").sticky()).await?;
    assert!(fdb_of(&ns, "d0", &name(1)).is_empty());
    assert_eq!(fdb_of(&ns, "d0", &name(3)), ["br0 static []"], "the entry no delete named");
    assert_eq!(fdb_of(&ns, "d0", &name(5)), ["- permanent [self]"]);
    Ok(())
}

/// #936: a resilient group's timers read back in seconds, as they are set
/// and as `ip nexthop` shows them. They are written in USER_HZ ticks and
/// were read raw: 120 s read 12000.
#[tokio::test]
async fn a_resilient_groups_timers_read_back_in_seconds() -> nlink::Result<()> {
    use nlink::netlink::nexthop::NexthopGroupBuilder;
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-nhres")?;
    let conn = ns.connection()?;
    ip_all(
        &ns,
        &[
            &["link", "add", "d0", "type", "dummy"],
            &["link", "set", "d0", "up"],
            &["addr", "add", "192.0.2.1/24", "dev", "d0"],
            &["nexthop", "add", "id", "1", "via", "192.0.2.2", "dev", "d0"],
            &["nexthop", "add", "id", "2", "via", "192.0.2.3", "dev", "d0"],
            &[
                "nexthop", "add", "id", "20", "group", "1/2", "type", "resilient", "buckets", "8", "idle_timer",
                "90", "unbalanced_timer", "45",
            ],
        ],
    )?;
    conn.add_nexthop_group(
        NexthopGroupBuilder::new(10)
            .resilient()
            .member(1, 1)
            .member(2, 1)
            .buckets(8)
            .idle_timer(120)
            .unbalanced_timer(30),
    )
    .await?;

    let by_ip = |id: &str| {
        let shown = ip_json(&ns, &["-d", "nexthop", "show", "id", id]).expect("ip nexthop show");
        let args = &items(&shown)[0]["resilient_args"];
        (args["idle_timer"].as_f64(), args["unbalanced_timer"].as_f64())
    };
    assert_eq!(by_ip("10"), (Some(120.0), Some(30.0)), "what nlink set, as ip shows it");

    for (id, idle, unbalanced) in [(10, 120, 30), (20, 90, 45)] {
        let group = conn.get_nexthop(id).await?.expect("the group exists");
        let params = group.resilient().expect("a resilient group");
        assert_eq!(
            (params.buckets, params.idle_timer, params.unbalanced_timer),
            (8, idle, unbalanced),
            "group {id}'s timers read back in seconds"
        );
    }
    Ok(())
}

/// #936: removing a rule removes that rule. The kernel deletes the first
/// rule that has what the request names, and compares neither `not` nor
/// what the request leaves out; so with a kept rule ahead of the removed
/// one that has the same priority, source and table, plus an `iif`, the
/// plan's delete took the kept rule.
#[tokio::test]
async fn removing_a_rule_leaves_the_rule_ahead_of_it_that_also_matches() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-ruledel")?;
    ns.exec("ip", &["link", "add", "d0", "type", "dummy"])?;
    let net = Ipv4Addr::new(10, 0, 0, 0);
    let kept = |c: NetworkConfig| {
        c.rule(100, |r| r.from(net, 8).iif("d0").table(100))
            .rule(100, |r| r.from(net, 8).iif("d0").oif("d0").table(100))
    };
    let steps = [
        // The kept rules first, so the kernel lists them first.
        kept(NetworkConfig::new()).rule(100, |r| r.from(net, 8).invert().table(100)),
        kept(NetworkConfig::new()),
        // And back, and away again: the rule is put where it was asked.
        kept(NetworkConfig::new()).rule(100, |r| r.from(net, 8).invert().table(100)),
        NetworkConfig::new().rule(100, |r| r.from(net, 8).iif("d0").oif("d0").table(100)),
    ];
    crate::common::converge::assert_transition_with_previous(&ns, &steps, async |i, _conn| {
        let mut at: Vec<String> = rules(&ns)
            .iter()
            .filter(|r| r["priority"] == 100)
            .map(|r| {
                let not = if r.get("not").is_some() { "not " } else { "" };
                let dev = |key: &str| r.get(key).map_or_else(String::new, |d| format!(" {key} {}", text(d)));
                format!("{not}from {}{}{}", text(&r["src"]), dev("iif"), dev("oif"))
            })
            .collect();
        at.sort();
        let want: &[&str] = match i {
            0 | 2 => &["from 10.0.0.0 iif d0", "from 10.0.0.0 iif d0 oif d0", "not from 10.0.0.0"],
            1 => &["from 10.0.0.0 iif d0", "from 10.0.0.0 iif d0 oif d0"],
            _ => &["from 10.0.0.0 iif d0 oif d0"],
        };
        if at != want {
            return Err(format!("step {}: the rules at pref 100 are {at:?}, not {want:?}", i + 1));
        }
        Ok(())
    })
    .await
}

/// #936: a bridge timer that is an odd number of centiseconds converges.
/// The kernel keeps it in jiffies, and at HZ=250 an odd value comes back
/// one lower (125 cs is 312 jiffies is 124 cs), so the diff sent it again
/// on every apply.
#[tokio::test]
async fn a_bridge_timer_of_odd_centiseconds_converges() -> nlink::Result<()> {
    use std::time::Duration;
    require_root!();
    nlink::require_modules!("bridge");
    let ns = TestNamespace::new("rg-brtimer")?;
    let step = |hello: u64, delay: u64, age: u64, ageing: u64| {
        NetworkConfig::new().link("br0", move |l| {
            l.bridge().bridge_options(|b| {
                b.hello_time(Duration::from_millis(hello))
                    .forward_delay(Duration::from_millis(delay))
                    .max_age(Duration::from_millis(age))
                    .ageing_time(Duration::from_millis(ageing))
            })
        })
    };
    let steps = [
        step(1250, 4010, 6050, 30_010),
        // A real change of one centisecond up is still a change …
        step(1260, 4020, 6060, 30_020),
        // … and so is an odd one from an even one.
        step(1270, 4030, 6070, 30_030),
    ];
    crate::common::converge::assert_transition(&ns, &steps, false, async |i, _conn| {
        let br = &items(&ip_json(&ns, &["-d", "link", "show", "br0"])?)[0]["linkinfo"]["info_data"];
        let read = [br["hello_time"].as_u64(), br["forward_delay"].as_u64(), br["max_age"].as_u64()];
        // What the kernel reports for each step's values at any HZ: the
        // value, or one centisecond less.
        let want: [u64; 3] = [[125, 401, 605], [126, 402, 606], [127, 403, 607]][i];
        for (read, want) in read.iter().zip(want) {
            if !matches!(read, Some(r) if *r == want || *r + 1 == want) {
                return Err(format!("step {}: ip reads {read:?} for a declared {want} cs", i + 1));
            }
        }
        Ok(())
    })
    .await
}

/// #936: a snapshot keeps every qdisc of a multiqueue device. The default
/// qdiscs under an `mq` root all have handle 0, and the snapshot's key was
/// (ifindex, handle): they collapsed into one entry.
#[tokio::test]
async fn a_stats_snapshot_keeps_each_default_qdisc_of_a_multiqueue_device() -> nlink::Result<()> {
    use nlink::{StatsSnapshot, TcHandle};
    require_root!();
    nlink::require_modules!("veth", "ifb");
    let ns = TestNamespace::new("rg-statsmq")?;
    let conn = ns.connection()?;
    // v0 with an `mq` that has a handle; v1, an ifb, with the `mq` the
    // kernel attaches when a multiqueue device comes up, which has none.
    ip_all(
        &ns,
        &[
            &["link", "add", "v0", "numtxqueues", "4", "type", "veth", "peer", "name", "p0"],
            &["link", "add", "v1", "numtxqueues", "4", "type", "ifb"],
            &["link", "set", "v1", "up"],
        ],
    )?;
    ns.exec("tc", &["qdisc", "replace", "dev", "v0", "root", "handle", "1:", "mq"])?;
    let (v0, v1) = (
        conn.get_link_by_name("v0").await?.expect("v0 exists").ifindex(),
        conn.get_link_by_name("v1").await?.expect("v1 exists").ifindex(),
    );

    let qdiscs = conn.get_qdiscs().await?;
    assert!(
        qdiscs.iter().filter(|q| q.ifindex() == v1).all(|q| q.handle_raw() == 0),
        "v1's qdiscs are the kernel's defaults, with no handle"
    );
    for (dev, ifindex) in [("v0", v0), ("v1", v1)] {
        let live = qdiscs.iter().filter(|q| q.ifindex() == ifindex).count();
        assert_eq!(live, 5, "{dev} has an mq root and a qdisc for each of its four queues");
    }
    let snapshot = StatsSnapshot::from_tc(&qdiscs, &[]);
    for (dev, ifindex) in [("v0", v0), ("v1", v1)] {
        let kept = snapshot.qdiscs.keys().filter(|(i, _)| *i == ifindex).count();
        assert_eq!(kept, 5, "the snapshot keeps each of {dev}'s five qdiscs");
    }
    // A qdisc with a handle is under it; one without is under its parent,
    // and the root one under 0.
    assert!(snapshot.qdiscs.contains_key(&(v0, TcHandle::major_only(1).as_raw())));
    assert!(snapshot.qdiscs.contains_key(&(v1, 0)));
    for queue in 1..=4 {
        assert!(snapshot.qdiscs.contains_key(&(v0, TcHandle::new(1, queue).as_raw())), "v0 queue {queue}");
        assert!(snapshot.qdiscs.contains_key(&(v1, TcHandle::new(0, queue).as_raw())), "v1 queue {queue}");
    }
    Ok(())
}
