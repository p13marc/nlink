//! Named stateful objects — counters, quotas, limits, conntrack helpers and
//! timeouts —
//! and object maps, checked on traffic; declared objects keep their live
//! state across applies, a quota is updated in place and a changed limit is
//! recreated without moving the rules that use it.

use std::net::Ipv4Addr;

use nlink::netlink::netfilter::IpProtocol;
use nlink::netlink::nftables::config::{Change, NftablesConfig};
use nlink::netlink::nftables::types::{
    BaseChain, Chain, CtState, Family, FilterHook, LimitUnit, PacketField, Priority, Rule, Set,
    SetDataType, SetElement,
};
use nlink::netlink::nftables::{
    CtHelperObject, CtTimeoutObject, LimitExpr, NftablesEvent, Object, ObjectConfig, ObjectState,
    ObjectType, QuotaExpr, RuleExpr, TcpTimeout, UdpTimeout,
};
use nlink::netlink::{Connection, Netfilter, Nftables};
use tokio_stream::StreamExt;

use crate::common::converge::assert_transition;
use crate::common::counters::rule_packets;
use crate::common::traffic::{in_ns, lo_up, send_udp};
use crate::common::{TestNamespace, with_timeout};

async fn ip_table_with_output(conn: &Connection<Nftables>) -> nlink::Result<()> {
    conn.add_table("t", Family::Ip).await?;
    conn.add_chain(
        Chain::new("t", "out")?
            .family(Family::Ip)
            .base(BaseChain::filter(FilterHook::Output, Priority::Filter)),
    )
    .await
}

async fn object(conn: &Connection<Nftables>, name: &str) -> nlink::Result<ObjectState> {
    let objects = conn.list_objects_in("t", Family::Ip).await?;
    Ok(objects
        .into_iter()
        .find(|o| o.name == name)
        .expect("object exists")
        .state)
}

fn packets(state: &ObjectState) -> u64 {
    match state {
        ObjectState::Counter { packets, .. } => *packets,
        other => panic!("not a counter: {other:?}"),
    }
}

/// `counter name "c"` counts into the shared counter; `reset_object`
/// returns the count and zeroes it in one step. The object is notified.
#[tokio::test]
async fn a_named_counter_counts_and_resets() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");

    let ns = TestNamespace::new("nft-obj-counter")?;
    let conn = ns.connection_for::<Nftables>()?;
    let watcher = ns.connection_for::<Nftables>()?;

    with_timeout(async {
        lo_up(&ns).await?;
        watcher.subscribe_all()?;
        let mut events = watcher.events().await;
        ip_table_with_output(&conn).await?;
        conn.add_object(&Object::counter("t", "c").family(Family::Ip))
            .await?;
        conn.add_rule(
            Rule::new("t", "out")
                .family(Family::Ip)
                .match_l4proto(17)
                .counter_named("c"),
        )
        .await?;
        loop {
            match events.next().await {
                Some(Ok(NftablesEvent::NewObject(o))) => {
                    assert_eq!((o.name.as_str(), o.object_type()), ("c", Some(ObjectType::Counter)));
                    break;
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => panic!("event stream ended"),
            }
        }
        send_udp(&ns, &["127.0.0.1:9"], 4);
        assert_eq!(packets(&object(&conn, "c").await?), 4);
        let before = conn
            .reset_object("t", "c", ObjectType::Counter, Family::Ip)
            .await?
            .expect("the counter exists");
        assert_eq!(packets(&before.state), 4);
        assert_eq!(packets(&object(&conn, "c").await?), 0);
        assert!(
            conn.reset_object("t", "nope", ObjectType::Counter, Family::Ip)
                .await?
                .is_none()
        );
        Ok(())
    })
    .await
}

/// `counter name ip daddr map @per_ip`: one counter per destination,
/// picked by an object map — ipset's per-element `counters`.
#[tokio::test]
async fn an_object_map_counts_each_destination_in_its_own_counter() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");

    let ns = TestNamespace::new("nft-obj-map")?;
    let conn = ns.connection_for::<Nftables>()?;

    with_timeout(async {
        lo_up(&ns).await?;
        ip_table_with_output(&conn).await?;
        for name in ["c2", "c3"] {
            conn.add_object(&Object::counter("t", name).family(Family::Ip))
                .await?;
        }
        let map = Set::new("t", "per_ip")
            .family(Family::Ip)
            .map(SetDataType::Object(ObjectType::Counter));
        conn.add_set(map.clone()).await?;
        conn.add_set_elements(
            &map,
            &[
                SetElement::ipv4(Ipv4Addr::new(127, 0, 0, 2)).object("c2"),
                SetElement::ipv4(Ipv4Addr::new(127, 0, 0, 3)).object("c3"),
            ],
        )
        .await?;
        conn.add_rule(
            Rule::new("t", "out")
                .family(Family::Ip)
                .match_l4proto(17)
                .objref_from_map(PacketField::Ip4Daddr, "per_ip"),
        )
        .await?;
        for (target, count) in [("127.0.0.2:9", 2), ("127.0.0.3:9", 3), ("127.0.0.4:9", 5)] {
            send_udp(&ns, &[target], count);
        }
        assert_eq!(packets(&object(&conn, "c2").await?), 2);
        assert_eq!(packets(&object(&conn, "c3").await?), 3);
        let elements = conn.list_set_elements("t", "per_ip", Family::Ip).await?;
        assert!(elements.iter().any(|e| e == &SetElement::ipv4(Ipv4Addr::new(127, 0, 0, 2)).object("c2")));
        Ok(())
    })
    .await
}

/// `quota until 100 bytes` matches 33-byte datagrams until the third has
/// used 99 of them; `quota over` matches the rest. A named quota reports
/// itself used up.
#[tokio::test]
async fn quotas_match_until_used_up_and_over_after() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_quota");

    let ns = TestNamespace::new("nft-obj-quota")?;
    let conn = ns.connection_for::<Nftables>()?;

    with_timeout(async {
        lo_up(&ns).await?;
        ip_table_with_output(&conn).await?;
        conn.add_object(&Object::quota("t", "q", QuotaExpr::new(100)).family(Family::Ip))
            .await?;
        for rule in [
            Rule::new("t", "out").match_l4proto(17).quota_until(100).counter(),
            Rule::new("t", "out").match_l4proto(17).quota_over(100).counter(),
            Rule::new("t", "out").match_l4proto(17).quota_named("q").counter(),
        ] {
            conn.add_rule(rule.family(Family::Ip)).await?;
        }
        send_udp(&ns, &["127.0.0.1:9"], 10);
        let rules = conn.list_rules("t", Family::Ip).await?;
        let counts: Vec<u64> = rules.iter().map(|r| r.counter().unwrap().0).collect();
        assert_eq!(counts, [3, 7, 3]);
        match object(&conn, "q").await? {
            ObjectState::Quota {
                bytes, consumed, depleted, ..
            } => assert_eq!((bytes, consumed, depleted), (100, 100, true)),
            other => panic!("not a quota: {other:?}"),
        }
        Ok(())
    })
    .await
}

fn declared(quota: u64, rate: u64) -> NftablesConfig {
    NftablesConfig::new().table("t", Family::Ip, move |t| {
        t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        })
        .object("web", ObjectConfig::Counter)
        .object("budget", ObjectConfig::Quota(QuotaExpr::new(quota)))
        // Burst 0 is the kernel's default, which it stores (and dumps) as 5.
        .object(
            "rate",
            ObjectConfig::Limit(LimitExpr::packets(rate, LimitUnit::Second).burst(0)),
        )
        .rule_keyed("out", "first", |r| r.match_l4proto(6).counter())
        .rule_keyed("out", "web", |r| r.match_l4proto(17).counter_named("web"))
        .rule_keyed("out", "budget", |r| r.match_l4proto(17).quota_named("budget"))
        .rule_keyed("out", "rate", |r| r.match_l4proto(17).limit_named("rate"))
        // The rule's own quota: the kernel echoes its consumption.
        .rule_keyed("out", "cap", |r| r.match_l4proto(17).quota_over(1 << 40))
        // An object map naming a declared counter.
        .set("per_ip", |s| {
            s.map(SetDataType::Object(ObjectType::Counter))
                .element(SetElement::ipv4(Ipv4Addr::LOCALHOST).object("web"))
        })
        .rule_keyed("out", "per_ip", |r| {
            r.match_l4proto(17).objref_from_map(PacketField::Ip4Daddr, "per_ip")
        })
        .rule_keyed("out", "last", |r| r.match_l4proto(1).counter())
    })
}

/// Declared objects converge and keep their live state: re-applying after
/// traffic leaves the counter counting, a changed quota keeps what it has
/// used, and a changed limit is recreated with the rule that uses it moved
/// back to its place.
#[tokio::test]
async fn declared_objects_converge_and_keep_their_state() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_quota", "nft_limit");

    let ns = TestNamespace::new("nft-obj-decl")?;
    let conn = ns.connection_for::<Nftables>()?;

    with_timeout(async {
        lo_up(&ns).await?;
        let first = declared(1_000_000, 1000);
        first.diff(&conn).await?.apply(&conn).await?;
        let again = first.diff(&conn).await?;
        assert!(again.is_empty(), "second diff must be empty: {again}");
        send_udp(&ns, &["127.0.0.1:9"], 3);
        let again = first.diff(&conn).await?;
        assert!(again.is_empty(), "traffic must not make a diff: {again}");
        // Counted by name and again through the map.
        assert_eq!(packets(&object(&conn, "web").await?), 6);

        // A bigger quota: updated in place, its consumption kept.
        let bigger = declared(2_000_000, 1000);
        let diff = bigger.diff(&conn).await?;
        let objects: Vec<_> = diff.objects().collect();
        assert!(matches!(objects[..], [Change::Update { .. }]), "{diff}");
        diff.apply(&conn).await?;
        match object(&conn, "budget").await? {
            ObjectState::Quota { bytes, consumed, .. } => {
                assert_eq!((bytes, consumed), (2_000_000, 99));
            }
            other => panic!("not a quota: {other:?}"),
        }
        assert_eq!(packets(&object(&conn, "web").await?), 6);

        // A new rate: the limit is recreated, and the rule using it moves
        // out of the way and back to the same place.
        let order = |rules: &[nlink::netlink::nftables::types::RuleInfo]| -> Vec<String> {
            rules.iter().filter_map(|r| r.key.clone()).collect()
        };
        let before = order(&conn.list_rules("t", Family::Ip).await?);
        let faster = declared(2_000_000, 2000);
        let diff = faster.diff(&conn).await?;
        let objects: Vec<_> = diff.objects().collect();
        let [Change::Recreate { cascade, .. }] = objects[..] else {
            panic!("the limit is recreated: {diff}");
        };
        let cascade: Vec<_> = cascade.iter().map(|c| (c.kind(), c.op())).collect();
        assert_eq!(
            cascade,
            [("rule", "update")],
            "the rule using it moves with it: {diff}"
        );
        diff.apply(&conn).await?;
        assert_eq!(order(&conn.list_rules("t", Family::Ip).await?), before);
        match object(&conn, "rate").await? {
            ObjectState::Limit(limit) => assert_eq!(limit.rate, 2000),
            other => panic!("not a limit: {other:?}"),
        }
        let again = faster.diff(&conn).await?;
        assert!(again.is_empty(), "second diff must be empty: {again}");
        Ok(())
    })
    .await
}

// ============================================================================
// #483 — what a recreate has to move out of the way
// ============================================================================

/// `ip t` with an output chain, an object map `m` of `object_type` holding
/// `127.0.0.1 -> target`, and a rule that uses the map.
fn object_map(
    object_type: ObjectType,
    target: &'static str,
    extra: impl Fn(
        nlink::netlink::nftables::config::DeclaredTableBuilder,
    ) -> nlink::netlink::nftables::config::DeclaredTableBuilder
    + 'static,
    interval: bool,
) -> NftablesConfig {
    NftablesConfig::new().table("t", Family::Ip, move |t| {
        extra(t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        }))
        .set("m", move |s| {
            let s = s
                .map(SetDataType::Object(object_type))
                .element(SetElement::ipv4(Ipv4Addr::LOCALHOST).object(target));
            if interval { s.interval() } else { s }
        })
        .rule_keyed("out", "per-ip", |r| {
            r.match_l4proto(17)
                .objref_from_map(PacketField::Ip4Daddr, "m")
        })
    })
}

/// An object map recreated under a rule that uses it (`counter name ip
/// daddr map @m`), and a limit recreated while an object map's element
/// names it: both were EBUSY on every apply. The rule was not seen as
/// bound to the map, and nothing released the element's hold on the
/// object (#483).
#[tokio::test]
async fn object_maps_and_their_objects_recreate() -> nlink::Result<()> {
    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_limit");

    let counted = |interval: bool| {
        object_map(
            ObjectType::Counter,
            "c",
            |t| t.object("c", ObjectConfig::Counter),
            interval,
        )
    };
    let limited = |rate: u64| {
        object_map(
            ObjectType::Limit,
            "l",
            move |t| {
                t.object(
                    "l",
                    ObjectConfig::Limit(LimitExpr::packets(rate, LimitUnit::Second).burst(0)),
                )
            },
            false,
        )
    };
    let cases = vec![
        case(
            "map-recreated-under-its-rule",
            vec![counted(false), counted(true)],
        ),
        case("object-recreated-in-a-map", vec![limited(10), limited(20)]),
    ];
    assert_converges("nft-objmap-rec", cases).await
}

/// Element changes to a constant set a rule is bound to are EBUSY, so the
/// set is recreated with the rule moved out of the way (#483).
#[tokio::test]
async fn a_bound_constant_set_takes_new_elements() -> nlink::Result<()> {
    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("nf_tables");

    let constant = |last: &'static [u8]| {
        NftablesConfig::new().table("t", Family::Ip, move |t| {
            t.chain("out", |c| {
                c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
            })
            .set("k", move |s| {
                last.iter().fold(
                    s.key_type(nlink::netlink::nftables::types::SetKeyType::Ipv4Addr)
                        .constant(),
                    |s, l| s.ipv4(Ipv4Addr::new(127, 0, 0, *l)),
                )
            })
            .rule_keyed("out", "k", |r| {
                r.match_in_set(PacketField::Ip4Daddr, "k").counter()
            })
        })
    };
    let cases = vec![case(
        "constant-set",
        vec![constant(&[1]), constant(&[1, 2])],
    )];
    assert_converges("nft-const-set", cases).await
}

// ============================================================================
// #703 — conntrack helper objects
// ============================================================================

/// #703: ct helper objects as nft writes them decode typed, and nlink
/// installs the same objects and rules: `nft` lists the two tables alike.
#[tokio::test]
async fn ct_helpers_read_and_write_as_nft_does() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack_ftp", "nf_conntrack_tftp");

    let ns = TestNamespace::new("nft-cthelper")?;
    let script = "table inet a {
 ct helper ftp-std { type \"ftp\" protocol tcp; }
 ct helper tftp4 { type \"tftp\" protocol udp; l3proto ip; }
 chain pre {
  type filter hook prerouting priority 0;
  tcp dport 21 ct helper set \"ftp-std\"
  udp dport 69 ct helper set \"tftp4\"
 }
}
";
    let file = std::env::temp_dir().join(format!("nlink-cthelper-{}.nft", std::process::id()));
    std::fs::write(&file, script).map_err(nlink::Error::from)?;
    let installed = ns.exec("nft", &["-f", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    installed?;

    let conn = ns.connection_for::<Nftables>()?;
    let ftp = CtHelperObject::new("ftp", 6);
    let tftp4 = CtHelperObject::new("tftp", 17).family(Family::Ip);
    conn.add_table("b", Family::Inet).await?;
    conn.add_object(&Object::ct_helper("b", "ftp-std", ftp.clone()).family(Family::Inet))
        .await?;
    conn.add_object(&Object::ct_helper("b", "tftp4", tftp4.clone()).family(Family::Inet))
        .await?;
    conn.add_chain(
        Chain::new("b", "pre")?
            .family(Family::Inet)
            .base(BaseChain::filter(FilterHook::Prerouting, Priority::Filter)),
    )
    .await?;
    let rule = || Rule::new("b", "pre").family(Family::Inet);
    conn.add_rule(rule().match_tcp_dport(21).set_ct_helper("ftp-std")).await?;
    conn.add_rule(rule().match_udp_dport(69).set_ct_helper("tftp4")).await?;

    let listed = |table: &str| -> nlink::Result<String> {
        let out = ns.exec("nft", &["list", "table", "inet", table])?;
        Ok(out.replacen(&format!("table inet {table}"), "table inet T", 1))
    };
    assert_eq!(listed("b")?, listed("a")?, "nlink's table b, nft's table a");

    let mut helpers: Vec<(String, ObjectState)> = conn
        .list_objects_in("a", Family::Inet)
        .await?
        .into_iter()
        .map(|o| (o.name, o.state))
        .collect();
    helpers.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(
        helpers,
        [
            ("ftp-std".to_string(), ObjectState::CtHelper(ftp)),
            ("tftp4".to_string(), ObjectState::CtHelper(tftp4)),
        ]
    );
    let unknown = conn
        .list_rules("a", Family::Inet)
        .await?
        .iter()
        .flat_map(|r| r.expressions())
        .filter(|e| matches!(e, RuleExpr::Unknown { .. }))
        .count();
    assert_eq!(unknown, 0, "`ct helper set` decodes typed");
    Ok(())
}

/// An FTP control connection to 127.0.0.1:21 whose server announces a
/// passive data port, then a connection to that port. With the ftp helper
/// on the control connection, the kernel expects the data connection, which
/// arrives `ct state related`. The helper reads a line only after one it has
/// seen end in that direction, so the server greets first, as servers do.
fn ftp_passive_exchange(ns: &TestNamespace) {
    in_ns(ns, || {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let control = TcpListener::bind("127.0.0.1:21").expect("bind 21");
        let data = TcpListener::bind("127.0.0.1:0").expect("bind data");
        let port = data.local_addr().expect("data port").port();
        let mut client = TcpStream::connect("127.0.0.1:21").expect("connect 21");
        let (mut server, _) = control.accept().expect("accept control");
        let mut buf = [0u8; 128];
        server.write_all(b"220 ready\r\n").expect("send 220");
        let _ = client.read(&mut buf).expect("read 220");
        client.write_all(b"PASV\r\n").expect("send PASV");
        let _ = server.read(&mut buf).expect("read PASV");
        let reply = format!(
            "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
            port >> 8,
            port & 0xff
        );
        server.write_all(reply.as_bytes()).expect("send 227");
        let _ = client.read(&mut buf).expect("read 227");
        let _data_client = TcpStream::connect(("127.0.0.1", port)).expect("connect data");
        let _ = data.accept().expect("accept data");
    })
}

/// An inet table whose output chain assigns the ftp helper `ftp-std`, for
/// both families or for `l3proto`, and counts related packets.
fn ftp_helper(l3proto: Option<Family>) -> NftablesConfig {
    NftablesConfig::new().table("t", Family::Inet, move |t| {
        let helper = CtHelperObject::new("ftp", 6);
        let helper = match l3proto {
            Some(family) => helper.family(family),
            None => helper,
        };
        t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        })
        .object("ftp-std", ObjectConfig::CtHelper(helper))
        .rule_keyed("out", "related", |r| r.match_ct_state(CtState::RELATED).counter())
        .rule_keyed("out", "ftp", |r| r.match_tcp_dport(21).set_ct_helper("ftp-std"))
    })
}

/// #703: a declared ct helper converges, the rule assigning it makes an
/// FTP data connection related, and a helper changed in place (both
/// families → IPv4 only) is recreated with its rule and still works.
#[tokio::test]
async fn a_declared_ct_helper_makes_ftp_data_related() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack_ftp");

    let ns = TestNamespace::new("nft-cthelper-ftp")?;
    lo_up(&ns).await?;
    let steps = [ftp_helper(None), ftp_helper(Some(Family::Ip))];
    assert_transition(&ns, &steps, false, async |i, conn| {
        let related = async || {
            rule_packets(conn, "t", Family::Inet, "out", 0)
                .await
                .map_err(|e| e.to_string())
        };
        let before = related().await?;
        ftp_passive_exchange(&ns);
        let after = related().await?;
        match conn.list_objects_in("t", Family::Inet).await {
            Ok(objects) if objects.len() == 1 => {}
            other => return Err(format!("objects: {other:?}")),
        }
        if after > before {
            Ok(())
        } else {
            Err(format!("step {}: no related packet ({before} -> {after})", i + 1))
        }
    })
    .await
}

// ============================================================================
// #703 — secmark objects
// ============================================================================

/// #703: a secmark object and the rule that sets it, as nft writes them,
/// decode typed, and nlink installs the same: `nft` lists the two tables
/// alike. The context is AppArmor's `unconfined`, which every AppArmor
/// kernel knows.
#[tokio::test]
async fn secmark_reads_and_writes_as_nft_does() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "apparmor");

    let ns = TestNamespace::new("nft-secmark")?;
    let script = "table inet a {
 secmark s1 { \"unconfined\" }
 chain out {
  type filter hook output priority 0;
  meta l4proto udp meta secmark set \"s1\"
 }
}
";
    let file = std::env::temp_dir().join(format!("nlink-secmark-{}.nft", std::process::id()));
    std::fs::write(&file, script).map_err(nlink::Error::from)?;
    let installed = ns.exec("nft", &["-f", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    installed?;

    let conn = ns.connection_for::<Nftables>()?;
    conn.add_table("b", Family::Inet).await?;
    let unconfined = ObjectConfig::Secmark("unconfined".to_string());
    conn.add_object(&Object::new("b", "s1", unconfined).family(Family::Inet)).await?;
    conn.add_chain(
        Chain::new("b", "out")?
            .family(Family::Inet)
            .base(BaseChain::filter(FilterHook::Output, Priority::Filter)),
    )
    .await?;
    conn.add_rule(
        Rule::new("b", "out")
            .family(Family::Inet)
            .match_l4proto(17)
            .set_secmark("s1"),
    )
    .await?;

    let listed = |table: &str| -> nlink::Result<String> {
        let out = ns.exec("nft", &["list", "table", "inet", table])?;
        Ok(out.replacen(&format!("table inet {table}"), "table inet T", 1))
    };
    assert_eq!(listed("b")?, listed("a")?, "nlink's table b, nft's table a");
    let objects = conn.list_objects_in("a", Family::Inet).await?;
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].state, ObjectState::Secmark("unconfined".to_string()));
    let unknown = conn
        .list_rules("a", Family::Inet)
        .await?
        .iter()
        .flat_map(|r| r.expressions())
        .filter(|e| matches!(e, RuleExpr::Unknown { .. }))
        .count();
    assert_eq!(unknown, 0, "`meta secmark set` decodes typed");
    Ok(())
}

/// #703: a declared secmark object marks what its rule marks: `meta secmark
/// != 0` counts the three datagrams after the rule that sets it, and none
/// before. Re-applying changes nothing.
#[tokio::test]
async fn a_declared_secmark_marks_packets() -> nlink::Result<()> {
    use nlink::netlink::nftables::types::MetaKey;
    use nlink::netlink::nftables::{CmpOp, Expr, Register};
    require_root!();
    nlink::require_modules!("nf_tables", "apparmor");

    let ns = TestNamespace::new("nft-secmark-tr")?;
    lo_up(&ns).await?;
    let conn = ns.connection_for::<Nftables>()?;
    let marked = |r: Rule| {
        r.match_l4proto(17)
            .expr(Expr::Meta { dreg: Register::R0, key: MetaKey::Secmark })
            .expr(Expr::Cmp { sreg: Register::R0, op: CmpOp::Neq, data: vec![0; 4] })
            .counter()
    };
    let cfg = NftablesConfig::new().table("t", Family::Inet, |t| {
        t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        })
        .object("s1", ObjectConfig::Secmark("unconfined".to_string()))
        .rule_keyed("out", "before", marked)
        .rule_keyed("out", "set", |r| r.match_l4proto(17).set_secmark("s1"))
        .rule_keyed("out", "after", marked)
    });
    cfg.diff(&conn).await?.apply(&conn).await?;
    let again = cfg.diff(&conn).await?;
    assert!(again.is_empty(), "second diff must be empty: {again}");

    send_udp(&ns, &["127.0.0.1:9"], 3);
    assert_eq!(rule_packets(&conn, "t", Family::Inet, "out", 0).await?, 0);
    assert_eq!(rule_packets(&conn, "t", Family::Inet, "out", 2).await?, 3);
    Ok(())
}

// ============================================================================
// Conntrack timeout objects
// ============================================================================

/// ct timeout objects as nft writes them decode typed, with every state of
/// their protocol, and nlink installs the same objects and rules: `nft`
/// lists the two tables alike.
#[tokio::test]
async fn ct_timeouts_read_and_write_as_nft_does() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack");

    let ns = TestNamespace::new("nft-cttimeout")?;
    let script = "table inet a {
 ct timeout tcp-short { protocol tcp; policy = { established: 3600, time_wait: 60 }; }
 ct timeout udp4 { protocol udp; l3proto ip; policy = { unreplied: 60 }; }
 chain pre {
  type filter hook prerouting priority 0;
  meta l4proto tcp ct timeout set \"tcp-short\"
  meta l4proto udp ct timeout set \"udp4\"
 }
}
";
    let file = std::env::temp_dir().join(format!("nlink-cttimeout-{}.nft", std::process::id()));
    std::fs::write(&file, script).map_err(nlink::Error::from)?;
    let installed = ns.exec("nft", &["-f", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    installed?;

    let conn = ns.connection_for::<Nftables>()?;
    let tcp = CtTimeoutObject::tcp([(TcpTimeout::Established, 3600), (TcpTimeout::TimeWait, 60)]);
    let udp4 = CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]).family(Family::Ip);
    conn.add_table("b", Family::Inet).await?;
    conn.add_object(&Object::ct_timeout("b", "tcp-short", tcp.clone()).family(Family::Inet))
        .await?;
    conn.add_object(&Object::ct_timeout("b", "udp4", udp4.clone()).family(Family::Inet))
        .await?;
    conn.add_chain(
        Chain::new("b", "pre")?
            .family(Family::Inet)
            .base(BaseChain::filter(FilterHook::Prerouting, Priority::Filter)),
    )
    .await?;
    let rule = || Rule::new("b", "pre").family(Family::Inet);
    conn.add_rule(rule().match_l4proto(6).set_ct_timeout("tcp-short"))
        .await?;
    conn.add_rule(rule().match_l4proto(17).set_ct_timeout("udp4"))
        .await?;

    let listed = |table: &str| -> nlink::Result<String> {
        let out = ns.exec("nft", &["list", "table", "inet", table])?;
        Ok(out.replacen(&format!("table inet {table}"), "table inet T", 1))
    };
    assert_eq!(listed("b")?, listed("a")?, "nlink's table b, nft's table a");

    // nft's objects read back typed: what was declared, in every state of
    // the protocol.
    let read = conn.list_objects_in("a", Family::Inet).await?;
    for (name, declared, states) in [("tcp-short", &tcp, 11), ("udp4", &udp4, 2)] {
        let state = read.iter().find(|o| o.name == name).map(|o| &o.state);
        let Some(ObjectState::CtTimeout(timeout)) = state else {
            panic!("{name}: {state:?}");
        };
        assert!(declared.is_met_by(timeout), "{name}: {timeout:?}");
        assert_eq!(timeout.timeouts.len(), states, "every state of {name}");
    }
    let unknown = conn
        .list_rules("a", Family::Inet)
        .await?
        .iter()
        .flat_map(|r| r.expressions())
        .filter(|e| matches!(e, RuleExpr::Unknown { .. }))
        .count();
    assert_eq!(unknown, 0, "`ct timeout set` decodes typed");
    Ok(())
}

/// An ip table whose output chain sets the UDP timeout policy `udp`, with
/// `unreplied` seconds, on every new UDP flow.
fn udp_timeout(unreplied: u32) -> NftablesConfig {
    NftablesConfig::new().table("t", Family::Ip, move |t| {
        t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        })
        .object(
            "udp",
            ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, unreplied)])),
        )
        .rule_keyed("out", "udp", |r| r.match_l4proto(17).set_ct_timeout("udp"))
    })
}

/// A declared ct timeout converges although the kernel reads back the
/// states it did not declare, a new UDP flow gets its timeout instead of the
/// namespace's 30 s, and a policy changed in place is recreated with its
/// rule and applies to the next flow.
#[tokio::test]
async fn a_declared_ct_timeout_sets_the_timeout_of_new_flows() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!(
        "nf_tables",
        "nft_ct",
        "nf_conntrack",
        "nf_conntrack_netlink"
    );

    let ns = TestNamespace::new("nft-cttimeout-udp")?;
    lo_up(&ns).await?;
    let unreplied = [120, 600];
    let steps = unreplied.map(udp_timeout);
    assert_transition(&ns, &steps, false, async |i, _conn| {
        let port = 40000 + u16::try_from(i).expect("few steps");
        send_udp(&ns, &[(Ipv4Addr::LOCALHOST, port)], 1);
        let nf: Connection<Netfilter> =
            nlink::Connection::new_in(ns.name()).map_err(|e| e.to_string())?;
        let entries = nf.get_conntrack().await.map_err(|e| e.to_string())?;
        let timeout = entries
            .iter()
            .find(|e| e.proto == IpProtocol::Udp && e.orig.dst_port == Some(port))
            .and_then(|e| e.timeout);
        let expected = unreplied[i];
        match timeout {
            Some(t) if t + 5 >= expected && t <= expected => Ok(()),
            other => Err(format!(
                "step {}: timeout {other:?}, expected {expected} s",
                i + 1
            )),
        }
    })
    .await
}

/// An `l3proto` that names the table's own family, as nft(8)'s own example
/// writes it (`table ip filter { ct timeout … { l3proto ip; … } }`), reads
/// back as the table's: the declaration converges instead of being recreated
/// by every apply, a timeout and a helper alike.
#[tokio::test]
async fn an_l3proto_that_is_the_tables_own_family_converges() -> nlink::Result<()> {
    use crate::common::converge::{assert_converges, case};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack", "nf_conntrack_ftp");

    let table = |family, object: ObjectConfig| {
        NftablesConfig::new().table("t", family, move |t| t.object("o", object))
    };
    let timeout = |l3| {
        ObjectConfig::CtTimeout(CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]).family(l3))
    };
    let helper = |l3| ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6).family(l3));
    let cases = vec![
        case("timeout, l3proto ip in ip", vec![table(Family::Ip, timeout(Family::Ip))]),
        case("timeout, l3proto ip6 in ip6", vec![table(Family::Ip6, timeout(Family::Ip6))]),
        case("helper, l3proto ip in ip", vec![table(Family::Ip, helper(Family::Ip))]),
        case("helper, l3proto ip6 in ip6", vec![table(Family::Ip6, helper(Family::Ip6))]),
    ];
    assert_converges("nft-l3proto", cases).await
}

/// The kernel ignores a state the protocol does not have and creates the
/// object without it, so the declaration would be recreated by every apply:
/// nlink refuses it before it is sent.
#[tokio::test]
async fn a_ct_timeout_state_its_protocol_does_not_have_is_refused() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack");

    let ns = TestNamespace::new("nft-cttimeout-state")?;
    let conn = ns.connection_for::<Nftables>()?;
    conn.add_table("t", Family::Ip).await?;
    for (protocol, state) in [(17, 3), (6, 12), (17, 0)] {
        let policy = CtTimeoutObject::new(protocol, [(1, 60), (state, 5)]);
        let refused = conn
            .add_object(&Object::ct_timeout("t", "o", policy).family(Family::Ip))
            .await
            .expect_err("a state the protocol does not have");
        assert!(
            refused.to_string().contains(&format!("no state {state}")),
            "protocol {protocol}: {refused}"
        );
    }
    assert!(conn.list_objects_in("t", Family::Ip).await?.is_empty());
    Ok(())
}

/// The kernel keeps a timeout in 32-bit jiffies and reads it as signed.
/// Above `i32::MAX / HZ` seconds it stores the object and reads it back as
/// declared, and a flow that takes it has expired by the time it is
/// tracked. nlink refuses such a timeout before it is sent; the longest it
/// sends reads back as declared and holds a flow.
#[tokio::test]
async fn a_ct_timeout_too_long_for_the_kernels_jiffies_is_refused() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!(
        "nf_tables",
        "nft_ct",
        "nf_conntrack",
        "nf_conntrack_netlink"
    );

    let ns = TestNamespace::new("nft-cttimeout-long")?;
    lo_up(&ns).await?;
    let conn = ns.connection_for::<Nftables>()?;
    let max = CtTimeoutObject::MAX_SECS;

    let too_long = udp_timeout(max + 1);
    let refused = too_long
        .diff(&conn)
        .await?
        .apply(&conn)
        .await
        .expect_err("a timeout the kernel's jiffies do not hold");
    assert!(refused.to_string().contains("is above 2147483 s"), "{refused}");
    assert!(conn.list_tables().await?.is_empty(), "nothing was committed");

    let longest = udp_timeout(max);
    longest.diff(&conn).await?.apply(&conn).await?;
    let again = longest.diff(&conn).await?;
    assert!(again.is_empty(), "the longest timeout converges: {again}");
    send_udp(&ns, &[(Ipv4Addr::LOCALHOST, 40100)], 1);
    let nf: Connection<Netfilter> = nlink::Connection::new_in(ns.name())?;
    let flow = nf
        .get_conntrack()
        .await?
        .iter()
        .find(|e| e.proto == IpProtocol::Udp && e.orig.dst_port == Some(40100))
        .and_then(|e| e.timeout);
    assert!(
        flow.is_some_and(|t| t + 5 >= max && t <= max),
        "a flow under the longest timeout is tracked with it: {flow:?}"
    );
    Ok(())
}

/// A state that leaves the declaration goes back to the namespace's
/// timeout (#921). The kernel reads back every state, the ones it filled in
/// from the namespace too, so only the states nlink recorded creating the
/// object tell the diff that one left; it recreates the object, and the
/// rule that holds it, which a timeout object needs, having no update.
/// A→B→A, each step converging: `replied` is 300, then what the same
/// declaration gets on a fresh table, then 300 again.
#[tokio::test]
async fn a_ct_timeout_state_that_leaves_the_declaration_returns_to_the_namespaces() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack");

    let ns = TestNamespace::new("nft-cttimeout-left")?;
    let policy = |table: &str, states: &[(UdpTimeout, u32)]| {
        let timeout = CtTimeoutObject::udp(states.iter().copied());
        NftablesConfig::new().table(table, Family::Ip, move |t| {
            t.object("udp", ObjectConfig::CtTimeout(timeout))
                .chain("pre", |c| c.base(BaseChain::filter(FilterHook::Prerouting, Priority::Filter)))
                .rule("pre", |r| r.match_l4proto(17).set_ct_timeout("udp"))
        })
    };
    let replied = async |conn: &Connection<Nftables>, table: &str| -> nlink::Result<Option<u32>> {
        let objects = conn.list_objects_in(table, Family::Ip).await?;
        Ok(match objects.into_iter().find(|o| o.name == "udp").map(|o| o.state) {
            Some(ObjectState::CtTimeout(timeout)) => {
                timeout.timeouts.get(&(UdpTimeout::Replied as u16)).copied()
            }
            other => panic!("not a ct timeout: {other:?}"),
        })
    };

    // What the one-state declaration gets on a table of its own: the
    // namespace's, 120 s (180 s before Linux 5.0).
    let conn = ns.connection_for::<Nftables>()?;
    let fresh = policy("fresh", &[(UdpTimeout::Unreplied, 60)]);
    fresh.diff(&conn).await?.apply(&conn).await?;
    let namespaces = replied(&conn, "fresh").await?.expect("the kernel fills in replied");
    assert_ne!(namespaces, 300);
    conn.del_table("fresh", Family::Ip).await?;

    let both = policy("t", &[(UdpTimeout::Unreplied, 60), (UdpTimeout::Replied, 300)]);
    let one = policy("t", &[(UdpTimeout::Unreplied, 60)]);
    let expected = [300, namespaces, 300];
    assert_transition(&ns, &[both.clone(), one, both], false, async |i, conn| {
        let got = replied(conn, "t").await.map_err(|e| e.to_string())?;
        if got == Some(expected[i]) {
            Ok(())
        } else {
            Err(format!("replied is {got:?}, not {}", expected[i]))
        }
    })
    .await
}

/// A ct timeout nlink did not create carries no record of its states, so
/// the diff compares it as it always has: the declared states only (#921).
/// A state nft set and the declaration leaves out is not a change.
#[tokio::test]
async fn a_ct_timeout_nft_made_compares_by_its_declared_states() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack");

    let ns = TestNamespace::new("nft-cttimeout-nft")?;
    let script = "table ip t {
 ct timeout udp-policy { protocol udp; policy = { unreplied: 60, replied: 300 }; }
}
";
    let file = std::env::temp_dir().join(format!("nlink-cttimeout-nft-{}.nft", std::process::id()));
    std::fs::write(&file, script).map_err(nlink::Error::from)?;
    let installed = ns.exec("nft", &["-f", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    installed?;

    let conn = ns.connection_for::<Nftables>()?;
    let one = NftablesConfig::new().table("t", Family::Ip, |t| {
        let timeout = CtTimeoutObject::udp([(UdpTimeout::Unreplied, 60)]);
        t.object("udp-policy", ObjectConfig::CtTimeout(timeout))
    });
    let diff = one.diff(&conn).await?;
    assert!(diff.is_empty(), "no record, no change: {diff}");
    Ok(())
}

/// A byte limit keeps a burst of 0, where a packet limit's reads back as 5:
/// a declared burst of 5 over a kernel one of 0 is a change. The diff read
/// both as 5 and left the kernel's 0 alone.
#[tokio::test]
async fn a_byte_limits_burst_of_zero_is_not_five() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_limit");

    let ns = TestNamespace::new("nft-limit-burst")?;
    let conn = ns.connection_for::<Nftables>()?;
    let limit = |burst| {
        let limit = LimitExpr::bytes(nlink::Bytes::new(1000), LimitUnit::Second).burst(burst);
        NftablesConfig::new().table("t", Family::Ip, move |t| {
            t.object("rate", ObjectConfig::Limit(limit))
        })
    };
    let burst = async || -> nlink::Result<u32> {
        Ok(match object(&conn, "rate").await? {
            ObjectState::Limit(limit) => limit.burst,
            other => panic!("not a limit: {other:?}"),
        })
    };
    for declared in [0, 5, 0] {
        let cfg = limit(declared);
        cfg.diff(&conn).await?.apply(&conn).await?;
        assert_eq!(burst().await?, declared, "a declared burst of {declared}");
        let again = cfg.diff(&conn).await?;
        assert!(again.is_empty(), "burst {declared} converges: {again}");
    }
    Ok(())
}

// ============================================================================
// #1013 — connection limits, expectations, synproxies and tunnels
// ============================================================================

/// ct expectation and synproxy objects as nft writes them decode typed, and
/// nlink installs the same objects and the rules that name them: `nft`
/// lists the two tables alike, and nlink prints nft's rules as nft does.
/// nft's `timeout 10m` is 600000 ms, which the kernel keeps as 600000 s, so
/// the object reads back with what it does and nlink writes it as that.
#[tokio::test]
async fn ct_expectations_and_synproxies_read_and_write_as_nft_does() -> nlink::Result<()> {
    use nlink::netlink::nftables::{CtExpectObject, SynproxyExpr};
    use std::time::Duration;
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack", "nft_synproxy");

    let ns = TestNamespace::new("nft-ctexpect")?;
    let lines = ["udp dport 5060 ct expectation set \"sip\"", "tcp dport 80 synproxy name \"web\""];
    let script = format!(
        "table inet a {{
 ct expectation sip {{ protocol udp; dport 5060; timeout 10m; size 8; l3proto ip; }}
 synproxy web {{ mss 1460; wscale 7; timestamp sack-perm; }}
 chain pre {{ type filter hook prerouting priority 0; {}; }}
 chain in {{ type filter hook input priority 0; {}; }}
}}
",
        lines[0], lines[1]
    );
    let file = std::env::temp_dir().join(format!("nlink-ctexpect-{}.nft", std::process::id()));
    std::fs::write(&file, script).map_err(nlink::Error::from)?;
    let installed = ns.exec("nft", &["-f", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    installed?;

    let conn = ns.connection_for::<Nftables>()?;
    let sip = CtExpectObject::new(IpProtocol::Udp, 5060, Duration::from_secs(600_000), 8)
        .family(Family::Ip);
    let web = SynproxyExpr::new().mss(1460).wscale(7).timestamp().sack_perm();
    conn.add_table("b", Family::Inet).await?;
    conn.add_object(&Object::ct_expectation("b", "sip", sip.clone()).family(Family::Inet))
        .await?;
    conn.add_object(&Object::synproxy("b", "web", web.clone()).family(Family::Inet))
        .await?;
    for (chain, hook) in [("pre", FilterHook::Prerouting), ("in", FilterHook::Input)] {
        conn.add_chain(
            Chain::new("b", chain)?
                .family(Family::Inet)
                .base(BaseChain::filter(hook, Priority::Filter)),
        )
        .await?;
    }
    let rule = |chain| Rule::new("b", chain).family(Family::Inet);
    conn.add_rule(rule("pre").match_udp_dport(5060).set_ct_expectation("sip"))
        .await?;
    conn.add_rule(rule("in").match_tcp_dport(80).synproxy_named("web"))
        .await?;

    let listed = |table: &str| -> nlink::Result<String> {
        let out = ns.exec("nft", &["list", "table", "inet", table])?;
        Ok(out.replacen(&format!("table inet {table}"), "table inet T", 1))
    };
    assert_eq!(listed("b")?, listed("a")?, "nlink's table b, nft's table a");

    let read = conn.list_objects_in("a", Family::Inet).await?;
    let state = |name: &str| read.iter().find(|o| o.name == name).map(|o| o.state.clone());
    assert_eq!(state("sip"), Some(ObjectState::CtExpect(sip)));
    assert_eq!(state("web"), Some(ObjectState::Synproxy(web)));
    let printed: Vec<Option<String>> = conn
        .list_rules("a", Family::Inet)
        .await?
        .iter()
        .map(|r| r.nft_syntax())
        .collect();
    assert_eq!(printed, lines.map(|l| Some(l.to_string())));
    Ok(())
}

/// An ip table whose output chain has every new UDP flow to port `trigger`
/// expect one to `dport` within `timeout` seconds.
fn udp_expectation(trigger: u16, dport: u16, timeout: u64) -> NftablesConfig {
    use nlink::netlink::nftables::CtExpectObject;
    use std::time::Duration;
    let expect = CtExpectObject::new(IpProtocol::Udp, dport, Duration::from_secs(timeout), 4);
    NftablesConfig::new().table("t", Family::Ip, move |t| {
        t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        })
        .object("e", ObjectConfig::CtExpect(expect))
        .rule_keyed("out", "expect", move |r| {
            r.match_udp_dport(trigger).set_ct_expectation("e")
        })
    })
}

/// A declared ct expectation converges, a UDP flow that reaches its rule
/// expects the declared connection for the declared number of **seconds**
/// (`/proc/net/nf_conntrack_expect` counts them down), and a changed one is
/// recreated with its rule and applies to the next flow.
#[tokio::test]
async fn a_declared_ct_expectation_expects_a_connection_for_its_timeout() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack");

    let ns = TestNamespace::new("nft-ctexpect-udp")?;
    lo_up(&ns).await?;
    // (trigger port, expected port, seconds) per step.
    let steps = [(5000, 9001, 300), (5001, 9002, 120)];
    let configs = steps.map(|(trigger, dport, timeout)| udp_expectation(trigger, dport, timeout));
    assert_transition(&ns, &configs, false, async |i, conn| {
        if i == 1 {
            let diff = configs[1].diff(conn).await.map_err(|e| e.to_string())?;
            if !diff.is_empty() {
                return Err(format!("step 2 did not converge: {diff}"));
            }
        }
        let (trigger, dport, timeout) = steps[i];
        if send_udp(&ns, &[(Ipv4Addr::LOCALHOST, trigger)], 1) != 1 {
            return Err(format!("step {}: the trigger was dropped", i + 1));
        }
        let table = ns
            .exec("cat", &["/proc/net/nf_conntrack_expect"])
            .map_err(|e| e.to_string())?;
        let line = table
            .lines()
            .find(|l| l.contains(&format!("dport={dport} ")))
            .ok_or_else(|| format!("step {}: no expectation for {dport}: {table:?}", i + 1))?;
        let left: u64 = line
            .split_whitespace()
            .next()
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| format!("unreadable: {line:?}"))?;
        if !(timeout - 5..=timeout).contains(&left) || !line.contains("proto=17") {
            return Err(format!("step {}: {line:?}, expected {timeout} s for udp", i + 1));
        }
        Ok(())
    })
    .await
}

/// An ip table whose output chain drops UDP once more than `count` flows
/// have reached it, by a named connection limit.
fn udp_connlimit(count: u32) -> NftablesConfig {
    use nlink::netlink::nftables::ConnlimitObject;
    NftablesConfig::new().table("t", Family::Ip, move |t| {
        t.chain("out", |c| {
            c.base(BaseChain::filter(FilterHook::Output, Priority::Filter))
        })
        .object("flows", ObjectConfig::Connlimit(ConnlimitObject::new(count).over()))
        .rule_keyed("out", "cap", |r| {
            r.match_l4proto(17).connlimit_named("flows").drop()
        })
    })
}

/// A declared connection limit converges and limits: of eight new UDP
/// flows, the first `count` go out and the rest are dropped. Changed, it
/// is recreated with its rule, counts afresh and lets the new count out.
#[tokio::test]
async fn a_declared_connlimit_limits_new_flows() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_connlimit", "nf_conntrack");

    let ns = TestNamespace::new("nft-connlimit")?;
    lo_up(&ns).await?;
    let counts = [2, 4];
    let steps = counts.map(udp_connlimit);
    assert_transition(&ns, &steps, false, async |i, _conn| {
        // Each target its own socket, so its own flow.
        let base = 41000 + 100 * u16::try_from(i).expect("few steps");
        let targets: Vec<_> = (0..8).map(|p| (Ipv4Addr::LOCALHOST, base + p)).collect();
        let sent = send_udp(&ns, &targets, 1);
        let expected = counts[i] as usize;
        if sent == expected {
            Ok(())
        } else {
            Err(format!("step {}: {sent} of 8 flows out, expected {expected}", i + 1))
        }
    })
    .await
}

/// Connection limits and tunnels nlink creates read back typed, and delete.
/// nft cannot be the oracle: 1.1.3 writes neither, and aborts listing a
/// table that holds either (`obj_type_name: Assertion … failed`). A
/// connection limit needs conntrack, which a netdev table does not have
/// (`EPROTO`); a tunnel goes anywhere.
#[tokio::test]
async fn connlimits_and_tunnels_read_back_as_created() -> nlink::Result<()> {
    use nlink::netlink::nftables::{
        ConnlimitObject, ErspanOptions, GeneveOption, TunnelObject, TunnelOptions,
    };
    use std::net::Ipv6Addr;
    require_root!();
    nlink::require_modules!("nf_tables", "nft_connlimit", "nft_tunnel");

    let ns = TestNamespace::new("nft-tunnel")?;
    let conn = ns.connection_for::<Nftables>()?;
    conn.add_table("t", Family::Netdev).await?;
    conn.add_table("c", Family::Inet).await?;
    let v4 = |id| TunnelObject::new(id, Ipv4Addr::new(192, 0, 2, 2));
    let v6 = |id| TunnelObject::new(id, "2001:db8::2".parse::<Ipv6Addr>().unwrap());
    let objects = [
        ("limit", ObjectConfig::Connlimit(ConnlimitObject::new(5))),
        ("over", ObjectConfig::Connlimit(ConnlimitObject::new(100).over())),
        ("plain", ObjectConfig::Tunnel(v4(1))),
        (
            "vxlan",
            ObjectConfig::Tunnel(
                v4(42)
                    .src(Ipv4Addr::new(192, 0, 2, 1))
                    .ports(0, 4789)
                    .tos(0x10)
                    .ttl(64)
                    .dont_fragment()
                    .options(TunnelOptions::Vxlan { gbp: 0x800 }),
            ),
        ),
        (
            "erspan1",
            ObjectConfig::Tunnel(v4(2).options(TunnelOptions::Erspan(ErspanOptions::V1 { index: 9 }))),
        ),
        (
            "erspan2",
            ObjectConfig::Tunnel(v4(3).seq_number().options(TunnelOptions::Erspan(
                ErspanOptions::V2 { hwid: 0x2A, direction: 1 },
            ))),
        ),
        (
            "geneve6",
            ObjectConfig::Tunnel(
                v6(7)
                    .src("2001:db8::1".parse::<Ipv6Addr>().unwrap())
                    .flowlabel(0x12345)
                    .zero_csum_tx()
                    .options(TunnelOptions::Geneve(vec![
                        GeneveOption::new(0x0102, 0x80, [1, 2, 3, 4]),
                        GeneveOption::new(0xFFFF, 1, [5; 8]),
                    ])),
            ),
        ),
    ];
    let table = |config: &ObjectConfig| match config {
        ObjectConfig::Connlimit(_) => ("c", Family::Inet),
        _ => ("t", Family::Netdev),
    };
    for (name, config) in &objects {
        let (t, family) = table(config);
        conn.add_object(&Object::new(t, name, config.clone()).family(family))
            .await?;
    }
    for (name, config) in &objects {
        let (t, family) = table(config);
        let read = conn.list_objects_in(t, family).await?;
        let state = read.iter().find(|o| o.name == *name).and_then(|o| o.state.config());
        assert_eq!(state.as_ref(), Some(config), "{name}");
    }
    let refused = conn
        .add_object(&Object::connlimit("t", "x", ConnlimitObject::new(1)).family(Family::Netdev))
        .await
        .expect_err("no conntrack in a netdev table");
    assert!(refused.to_string().contains("errno 71"), "{refused}");
    for (name, config) in &objects {
        let (t, family) = table(config);
        conn.del_object(t, name, config.object_type(), family).await?;
    }
    assert!(conn.list_objects_in("t", Family::Netdev).await?.is_empty());
    assert!(conn.list_objects_in("c", Family::Inet).await?.is_empty());
    Ok(())
}

/// Declared tunnels converge, before and after a change, which recreates
/// them.
#[tokio::test]
async fn declared_tunnels_converge_and_recreate() -> nlink::Result<()> {
    use crate::common::converge::{assert_converges, case};
    use nlink::netlink::nftables::{ErspanOptions, TunnelObject, TunnelOptions};
    use std::net::Ipv6Addr;
    require_root!();
    nlink::require_modules!("nf_tables", "nft_tunnel");

    let table = |tunnel: TunnelObject| {
        NftablesConfig::new().table("t", Family::Netdev, move |t| {
            t.object("tun", ObjectConfig::Tunnel(tunnel))
        })
    };
    let v4 = || TunnelObject::new(10, Ipv4Addr::new(192, 0, 2, 2));
    let v6 = || TunnelObject::new(10, "2001:db8::2".parse::<Ipv6Addr>().unwrap());
    let cases = vec![
        case("ttl", vec![table(v4()), table(v4().ttl(32))]),
        case("id and source", vec![table(v4()), table(TunnelObject::new(11, Ipv4Addr::new(192, 0, 2, 2)).src(Ipv4Addr::new(192, 0, 2, 1)))]),
        case("options", vec![
            table(v4().options(TunnelOptions::Vxlan { gbp: 1 })),
            table(v4().options(TunnelOptions::Erspan(ErspanOptions::V2 { hwid: 1, direction: 0 }))),
            table(v4()),
        ]),
        case("family", vec![table(v4()), table(v6().flowlabel(7))]).purging(),
    ];
    assert_converges("nft-tunnel-decl", cases).await
}

/// A declared synproxy converges, and a change to it is an update in
/// place: the object and the rule that names it stay, and the kernel
/// holds the new options.
#[tokio::test]
async fn a_declared_synproxy_is_updated_in_place() -> nlink::Result<()> {
    use nlink::netlink::nftables::SynproxyExpr;
    require_root!();
    nlink::require_modules!("nf_tables", "nft_synproxy");

    let declared = |synproxy: SynproxyExpr| {
        NftablesConfig::new().table("t", Family::Ip, move |t| {
            t.chain("in", |c| {
                c.base(BaseChain::filter(FilterHook::Input, Priority::Filter))
            })
            .object("web", ObjectConfig::Synproxy(synproxy))
            .rule_keyed("in", "web", |r| r.match_tcp_dport(80).synproxy_named("web"))
        })
    };
    let ns = TestNamespace::new("nft-synproxy")?;
    let conn = ns.connection_for::<Nftables>()?;
    let first = SynproxyExpr::new().mss(1460).wscale(7);
    let second = SynproxyExpr::new().mss(1400).wscale(5).timestamp().sack_perm();
    with_timeout(async {
        let cfg = declared(first);
        cfg.diff(&conn).await?.apply(&conn).await?;
        let again = cfg.diff(&conn).await?;
        assert!(again.is_empty(), "second diff must be empty: {again}");
        let handles = |objects: &[nlink::netlink::nftables::ObjectInfo]| -> Vec<u64> {
            objects.iter().map(|o| o.handle).collect()
        };
        let before = handles(&conn.list_objects_in("t", Family::Ip).await?);
        let rule_before: Vec<u64> = conn.list_rules("t", Family::Ip).await?.iter().map(|r| r.handle).collect();

        let cfg = declared(second.clone());
        let diff = cfg.diff(&conn).await?;
        let objects: Vec<_> = diff.objects().collect();
        assert!(matches!(objects[..], [Change::Update { .. }]), "{diff}");
        assert_eq!(diff.change_count(), 1, "{diff}");
        diff.apply(&conn).await?;
        let after = conn.list_objects_in("t", Family::Ip).await?;
        assert_eq!(handles(&after), before, "the same object");
        assert_eq!(after[0].state, ObjectState::Synproxy(second));
        let rule_after: Vec<u64> = conn.list_rules("t", Family::Ip).await?.iter().map(|r| r.handle).collect();
        assert_eq!(rule_after, rule_before, "the same rule");
        let again = cfg.diff(&conn).await?;
        assert!(again.is_empty(), "second diff must be empty: {again}");
        Ok(())
    })
    .await
}
