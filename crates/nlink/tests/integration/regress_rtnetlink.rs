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
use nlink::netlink::srv6::{Srv6Encap, Srv6LocalBuilder};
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
    known_bug!(
        927,
        empty && at_100 == 1,
        "the second diff is empty and one rule is at pref 100 (diff empty: {empty}, rules: {at_100})"
    );
    Ok(())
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
    known_bug!(
        928,
        back.as_ref().is_ok_and(|back| *back == cfg),
        "`::/0 dev wg0` reads back as itself from {json}"
    );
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
    known_bug!(
        930,
        added.is_ok() && listed,
        "VLAN 10 is on br0 (add: {}, listed by bridge: {listed})",
        said(&added)
    );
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
    // The setting is `all || device`. A new namespace's `all` is 0, and the
    // device's own is declared here, through netlink: /proc/sys is read-only
    // in the CI lane.
    let declare = |address: &str| {
        NetworkConfig::new()
            .link("d1", |l| {
                l.dummy().up().ipv4_conf(Ipv4Devconf::PromoteSecondaries, 0)
            })
            .address("d1", address)
            .expect("a valid address")
    };
    let a = declare("10.1.0.1/24");
    let b = declare("10.1.0.2/24");
    assert!(a.apply(&conn).await?.is_success(), "A applies");
    let read = |name: &str| {
        ns.exec(
            "cat",
            &[&format!(
                "/proc/sys/net/ipv4/conf/{name}/promote_secondaries"
            )],
        )
    };
    // A new namespace copies `all` from the host's (`devconf_inherit_init_net`
    // 0), and a host may have it on. Turn it off where /proc/sys can be
    // written; the skip below is for where it cannot, and the CI lane's
    // skip ledger does not list this test.
    if read("all")?.trim() != "0" {
        let _ = ns.exec(
            "sh",
            &[
                "-c",
                "echo 0 > /proc/sys/net/ipv4/conf/all/promote_secondaries",
            ],
        );
    }
    let (all, own) = (read("all")?, read("d1")?);
    if all.trim() != "0" {
        eprintln!(
            "Skipping test: net.ipv4.conf.all.promote_secondaries is {} in a new namespace",
            all.trim()
        );
        return Ok(());
    }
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
    known_bug!(
        931,
        now.iter().any(|(local, _)| local == "10.1.0.2") && now.len() == 1,
        "d1 has 10.1.0.2 and nothing else after A -> B (it has {now:?})"
    );
    Ok(())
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
    known_bug!(
        932,
        found.is_some(),
        "get_address_by_ip finds a point-to-point address by its local address"
    );

    let deleted = conn.del_address("d0", local, 32).await;
    let left = v4_addresses(&ns, "d0");
    assert!(
        left.iter().any(|(local, _)| local == "192.0.2.1"),
        "the other address on d0 is not what the delete named: {left:?}"
    );
    known_bug!(
        932,
        deleted.is_ok() && !left.iter().any(|(local, _)| local == "10.0.0.1"),
        "del_address removes a point-to-point address named by its local address (got {}, left {left:?})",
        said(&deleted)
    );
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
    known_bug!(
        933,
        via.is_ok() && !has("10.9.0.0/16"),
        "del_route_v4 removes a route through a gateway (got {})",
        said(&via)
    );
    known_bug!(
        933,
        stat.is_ok() && !has("10.8.0.0/16"),
        "del_route_v4 removes a `proto static` route (got {})",
        said(&stat)
    );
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
/// too. Seven constructors left out an attribute the kernel requires, or
/// prefixed the SRH with a mode word only `seg6` encap has.
///
/// `ip` goes first, on its own SID, and decides whether the action can be
/// installed in this environment at all (End.DT4 and End.DT46 need
/// `net.vrf.strict_mode`, which a read-only /proc/sys cannot set).
#[tokio::test]
async fn every_seg6local_action_ip_installs_nlink_installs_too() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy", "vrf");
    let ns = srv6_namespace("rg-seg6local")?;
    let conn = ns.connection()?;
    ns.exec_ignore("sh", &["-c", "echo 1 > /proc/sys/net/vrf/strict_mode"]);

    let sid = |n: u16| Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 1, n);
    let seg: Ipv6Addr = "fc00::99".parse().expect("an address");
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
    ];
    let mut compared = 0;
    for (n, (action, ip_words, builder)) in cases.into_iter().enumerate() {
        let ip_sid = format!("fc00::2:{}/128", n + 1);
        let mut args = vec![
            "-6",
            "route",
            "add",
            ip_sid.as_str(),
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
        known_bug!(
            935,
            installed.is_ok(),
            "{action} installs through nlink as it does through ip (got {})",
            said(&installed)
        );
    }
    assert!(
        compared >= 5,
        "ip installed {compared} of the seven actions; the test compared too few"
    );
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
    known_bug!(
        935,
        b6.contains("fc00::99"),
        "End.B6 reads back with its segment fc00::99 (read {b6})"
    );
    match dt4 {
        Ok(_) => {
            let dt4 = action_of("fc00::2:2");
            known_bug!(
                935,
                dt4.contains("100"),
                "End.DT4 reads back with vrftable 100 (read {dt4})"
            );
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
    known_bug!(
        935,
        by_nlink == by_ip,
        "the inline SRH nlink sends has the slots ip sends (ip {by_ip:?}, nlink {by_nlink:?})"
    );
    Ok(())
}
