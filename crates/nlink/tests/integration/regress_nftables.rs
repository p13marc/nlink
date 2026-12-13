//! Regression tests for the nftables findings of the 2026-12-12
//! pre-release review (#1019).
//!
//! Each test states what should hold, and names the issue it was written
//! for (#980 to #989). They were `known_bug!` markers, or failed against
//! the code as it was, until the fix; #987's finding did not reproduce,
//! and its test says what holds instead. Rulesets are installed and read
//! back through `nft`, which is 1.0.6 in CI and newer on a developer's
//! host.

use std::net::Ipv4Addr;

use nlink::netlink::nftables::{
    BaseChain, Chain, Family, LogExpr, LogLevel, NatHook, Priority, RedirExpr, Rule, Set,
    SetElement, SetElementData, SetKeyType, Verdict,
};
use nlink::netlink::{Connection, Nftables};

use crate::common::TestNamespace;

/// A namespace with `script` loaded through `nft -f`, and a connection.
fn ruleset(name: &str, script: &str) -> nlink::Result<(TestNamespace, Connection<Nftables>)> {
    let ns = TestNamespace::new(name)?;
    let file =
        std::env::temp_dir().join(format!("nlink-regress-{name}-{}.nft", std::process::id()));
    std::fs::write(&file, script).map_err(nlink::Error::from)?;
    let installed = ns.exec("nft", &["-f", file.to_str().expect("a UTF-8 path")]);
    let _ = std::fs::remove_file(&file);
    installed?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    Ok((ns, nft))
}

/// How many elements `nft` lists in `ip t s`.
fn held(ns: &TestNamespace) -> nlink::Result<usize> {
    let listed = ns.exec("nft", &["-j", "list", "set", "ip", "t", "s"])?;
    let listed: serde_json::Value = serde_json::from_str(&listed).expect("nft prints JSON");
    Ok(listed["nftables"]
        .as_array()
        .and_then(|objects| objects.iter().find_map(|o| o["set"]["elem"].as_array()))
        .map_or(0, Vec::len))
}

/// #980: one `add_set_elements` call with 5000 elements adds 5000, and one
/// delete removes them. The element nest passed 64 KiB, its length was
/// clamped, and the kernel read the rest as top-level attributes: an error
/// naming a missing table, or `Ok` with 4095 elements.
#[tokio::test]
async fn five_thousand_set_elements_in_one_call_are_all_added() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftbig",
        "table ip t {\n set s { type ipv4_addr; size 65536; }\n}\n",
    )?;
    let set = Set::new("t", "s")
        .family(Family::Ip)
        .key_type(SetKeyType::Ipv4Addr);
    // Both of the issue's shapes: 10.0.x.y was refused for a table "that
    // does not exist", 192.168.x.y was `Ok` with 4095 added.
    for base in [0x0a00_0000u32, 0xc0a8_0000] {
        let elements: Vec<SetElement> = (0..5000u32)
            .map(|i| SetElement::ipv4(Ipv4Addr::from(base + i)))
            .collect();

        nft.add_set_elements(&set, &elements).await?;
        assert_eq!(held(&ns)?, 5000, "5000 elements added in one call are in the set");
        assert_eq!(nft.list_set_elements("t", "s", Family::Ip).await?.len(), 5000);

        // All but the last, so a delete that took everything would show.
        nft.del_set_elements(&set, &elements[..4999]).await?;
        assert_eq!(held(&ns)?, 1, "4999 elements deleted in one call are gone, the other is not");
        nft.del_set_elements(&set, &elements[4999..]).await?;
    }
    Ok(())
}

/// #980: an interval set's ranges are split between messages too, each
/// with its end, and the batch is still one: a range the kernel refuses
/// leaves none of the others behind.
#[tokio::test]
async fn a_long_list_of_ranges_is_added_whole_or_not_at_all() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftbigranges",
        "table ip t {\n set s { type ipv4_addr; flags interval; }\n}\n",
    )?;
    let set = Set::new("t", "s")
        .family(Family::Ip)
        .key_type(SetKeyType::Ipv4Addr)
        .interval();
    // 10.x.y.0-10.x.y.9, 6000 of them: two wire elements each.
    let range = |i: u32| {
        let start = 0x0a00_0000 + (i << 8);
        SetElement::ipv4_range(Ipv4Addr::from(start), Ipv4Addr::from(start + 9))
    };
    let ranges: Vec<SetElement> = (0..6000).map(range).collect();

    nft.add_set_elements(&set, &ranges).await?;
    assert_eq!(held(&ns)?, 6000, "6000 ranges added in one call are in the set");
    let back = nft.list_set_elements("t", "s", Family::Ip).await?;
    assert_eq!(back.len(), 6000);
    assert!(
        back.iter().all(|e| e.key_end().is_some_and(|end| end[3] == 9)),
        "every range ends where it was declared"
    );

    // A second list whose last range overlaps one that is there: the kernel
    // refuses it, and with it every message of the batch.
    let mut more: Vec<SetElement> = (6000..12000).map(range).collect();
    more.push(SetElement::ipv4_range(
        Ipv4Addr::new(10, 0, 0, 5),
        Ipv4Addr::new(10, 0, 0, 20),
    ));
    let refused = nft.add_set_elements(&set, &more).await;
    assert!(refused.is_err(), "an overlapping range is refused");
    assert_eq!(held(&ns)?, 6000, "and none of the list it came in was added");
    Ok(())
}

/// #980: a declared set past both limits, the 64 KiB of one element list
/// and the 208 KiB of a socket's default send buffer, converges.
#[tokio::test]
async fn a_declared_set_of_twenty_thousand_elements_converges() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::NftablesConfig;
    require_root!();
    nlink::require_modules!("nf_tables");
    let ns = TestNamespace::new("rg-nftdeclbig")?;
    let declared = |count: u32| {
        NftablesConfig::new().table("t", Family::Ip, move |t| {
            t.set("s", move |s| {
                s.key_type(SetKeyType::Ipv4Addr)
                    .elements((0..count).map(|i| SetElement::ipv4(Ipv4Addr::from(0x0a00_0000 + i))))
            })
        })
    };

    // 20000, then 15000 of them: 5000 deletes in one batch as well.
    let steps = [declared(20_000), declared(15_000)];
    crate::common::converge::assert_transition(&ns, &steps, false, async |i, _| {
        let want = [20_000, 15_000][i];
        match held(&ns) {
            Ok(have) if have == want => Ok(()),
            other => Err(format!("nft lists {other:?} elements, not {want}")),
        }
    })
    .await
}

/// #981: a catch-all element reads back with its data. The read built it
/// from its flags alone.
#[tokio::test]
async fn a_catch_all_map_element_reads_back_with_its_verdict() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (_ns, nft) = ruleset(
        "rg-nftcatchall",
        "table ip t {\n map m { type ipv4_addr : verdict; elements = { 1.1.1.1 : accept, * : drop } }\n \
         map im { type ipv4_addr : verdict; flags interval; elements = { 10.0.0.0/24 : accept, * : drop } }\n}\n",
    )?;

    let elements = nft.list_set_elements("t", "m", Family::Ip).await?;

    assert_eq!(elements.len(), 2, "both elements are listed: {elements:?}");
    let catch_all = elements
        .iter()
        .find(|e| e.is_catchall())
        .expect("the catch-all element is listed as one");
    assert_eq!(
        catch_all.data(),
        Some(&SetElementData::Verdict(Verdict::Drop)),
        "the catch-all element of `* : drop` has its verdict (it reads {catch_all:?})"
    );
    assert_eq!(*catch_all, SetElement::catchall().verdict(Verdict::Drop));

    // In an interval map it is still no range: it sorted first, with its
    // empty key, and came back as a range from nothing.
    let elements = nft.list_set_elements("t", "im", Family::Ip).await?;
    assert_eq!(
        elements,
        [
            SetElement::ipv4_range(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255))
                .verdict(Verdict::Accept),
            SetElement::catchall().verdict(Verdict::Drop),
        ]
    );
    Ok(())
}

/// The lines of `nft list map ip t <map>` that hold its elements, as one
/// string without spaces to compare across nft versions.
fn listed_elements(ns: &TestNamespace, map: &str) -> nlink::Result<String> {
    let listed = ns.exec("nft", &["list", "map", "ip", "t", map])?;
    let at = listed.find("elements = {").map_or(listed.len(), |at| at + "elements = {".len());
    let end = listed[at..].find('}').map_or(listed.len(), |end| at + end);
    Ok(listed[at..end].split_whitespace().collect())
}

/// #981: a catch-all element can be written, and deleted. There was no
/// constructor, and the writer never sent the flag.
#[tokio::test]
async fn a_catch_all_element_is_added_and_deleted() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftcatchallw",
        "table ip t {\n map m { type ipv4_addr : verdict; }\n \
         map im { type ipv4_addr : verdict; flags interval; }\n}\n",
    )?;
    let m = Set::new("t", "m").family(Family::Ip).vmap();
    let im = Set::new("t", "im").family(Family::Ip).vmap().interval();
    let star = SetElement::catchall().verdict(Verdict::Drop);

    nft.add_set_elements(&m, &[SetElement::ipv4(Ipv4Addr::new(1, 1, 1, 1)).verdict(Verdict::Accept), star.clone()])
        .await?;
    assert_eq!(listed_elements(&ns, "m")?, "1.1.1.1:accept,*:drop");
    let range = SetElement::ipv4_range(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
    nft.add_set_elements(&im, &[range.verdict(Verdict::Accept), star.clone()])
        .await?;
    assert_eq!(listed_elements(&ns, "im")?, "10.0.0.0/24:accept,*:drop");

    // A set holds one; a list with two is refused before it is sent.
    let twice = nft.add_set_elements(&m, &[star.clone(), star.clone()]).await;
    assert!(twice.is_err_and(|e| e.to_string().contains("one catch-all element")));

    for (set, name, left) in [(&m, "m", "1.1.1.1:accept"), (&im, "im", "10.0.0.0/24:accept")] {
        nft.del_set_elements(set, std::slice::from_ref(&star)).await?;
        assert_eq!(listed_elements(&ns, name)?, left, "only the catch-all element is deleted");
    }
    Ok(())
}

/// #981: a declared map with a catch-all element converges, one whose
/// verdict changes is replaced, and one nobody declared is removed by an
/// exact apply. The diff put the kernel's in its removals, and the writer
/// then refused it for its 0-byte key, on every apply.
#[tokio::test]
async fn a_declared_catch_all_element_converges_and_an_undeclared_one_goes() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::NftablesConfig;
    require_root!();
    nlink::require_modules!("nf_tables");
    let ns = TestNamespace::new("rg-nftcatchalld")?;
    let declared = |star: Option<Verdict>| {
        NftablesConfig::new().table("t", Family::Ip, move |t| {
            t.set("m", |s| {
                let s = s.vmap().element(SetElement::ipv4(Ipv4Addr::new(1, 1, 1, 1)).verdict(Verdict::Accept));
                match &star {
                    Some(verdict) => s.element(SetElement::catchall().verdict(verdict.clone())),
                    None => s,
                }
            })
            .set("im", |s| {
                let range = SetElement::ipv4_range(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
                let s = s.vmap().interval().element(range.verdict(Verdict::Accept));
                match &star {
                    Some(verdict) => s.element(SetElement::catchall().verdict(verdict.clone())),
                    None => s,
                }
            })
        })
    };
    let steps = [
        declared(Some(Verdict::Drop)),
        declared(Some(Verdict::Accept)),
        declared(None),
    ];
    let wanted = ["*:drop", "*:accept", ""];
    crate::common::converge::assert_transition(&ns, &steps, false, async |i, _| {
        for (map, first) in [("m", "1.1.1.1:accept"), ("im", "10.0.0.0/24:accept")] {
            let want = [first, wanted[i]].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(",");
            let have = listed_elements(&ns, map).map_err(|e| e.to_string())?;
            if have != want {
                return Err(format!("map {map} holds `{have}`, not `{want}`"));
            }
        }
        Ok(())
    })
    .await?;

    // Someone adds one by hand to each map: an exact apply removes it.
    // (nft 1.0.6, CI's, cannot add one to an interval map; nlink does.)
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    ns.exec("nft", &["add", "element", "ip", "t", "m", "{ * : drop }"])?;
    let im = Set::new("t", "im").family(Family::Ip).vmap().interval();
    nft.add_set_elements(&im, &[SetElement::catchall().verdict(Verdict::Drop)])
        .await?;
    for map in ["m", "im"] {
        assert!(listed_elements(&ns, map)?.ends_with("*:drop"), "{map} has its catch-all");
    }
    let config = declared(None);
    let diff = config.diff(&nft).await?;
    assert!(!diff.is_empty(), "the undeclared catch-all elements are a difference");
    diff.apply(&nft).await?;
    assert!(config.diff(&nft).await?.is_empty(), "and one apply removes them");
    for (map, left) in [("m", "1.1.1.1:accept"), ("im", "10.0.0.0/24:accept")] {
        assert_eq!(listed_elements(&ns, map)?, left);
    }
    Ok(())
}

/// #983: a redirect port set on a `RedirExpr` reaches the kernel. The raw
/// expression named register 0 as the port's source and nothing loaded the
/// port into it, so the rule redirected to whatever the match left there.
#[tokio::test]
async fn a_redirect_port_given_to_redir_expr_reaches_the_kernel() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_chain_nat", "nft_redir");
    let (ns, nft) = ruleset(
        "rg-nftredir",
        "table ip t {\n chain pre { type nat hook prerouting priority -100; }\n}\n",
    )?;

    nft.add_rule(
        Rule::new("t", "pre")
            .family(Family::Ip)
            .match_tcp_dport(80)
            .expr(RedirExpr::new().port(3128)),
    )
    .await?;

    let chain = ns.exec("nft", &["list", "chain", "ip", "t", "pre"])?;
    let rule = chain
        .lines()
        .find(|l| l.contains("redirect"))
        .unwrap_or_default()
        .trim();
    assert!(
        rule.contains("redirect to :3128"),
        "the rule redirects to port 3128 (nft lists `{rule}`)"
    );
    Ok(())
}

/// #983, by traffic: with listeners on 80 and on 3128, a connection to
/// port 80 reaches the one on 3128. A listing cannot show a redirect to
/// "the register"; the rule above went to port 80 with no error.
#[tokio::test]
async fn a_raw_redirect_sends_the_connection_to_its_port() -> nlink::Result<()> {
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::{Duration, Instant};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_chain_nat", "nft_redir", "veth");
    let pair = crate::common::topo::NsPair::new("rg-nftredirtcp", 83).await?;
    let nft: Connection<Nftables> = Connection::new_in(pair.b.name())?;
    nft.add_table("t", Family::Ip).await?;
    nft.add_chain(
        Chain::new("t", "pre")?
            .family(Family::Ip)
            .base(BaseChain::nat(NatHook::Prerouting, Priority::DstNat)),
    )
    .await?;
    nft.add_rule(
        Rule::new("t", "pre")
            .family(Family::Ip)
            .match_tcp_dport(80)
            .expr(RedirExpr::new().port(3128)),
    )
    .await?;

    // Both listeners in `b`, then one connection from `a` to port 80.
    let b_name = pair.b.name().to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let accepted = std::thread::spawn(move || {
        let _ns = nlink::netlink::namespace::enter(&b_name).expect("enter the receiving netns");
        let listeners: Vec<(u16, TcpListener)> = [80u16, 3128]
            .into_iter()
            .map(|port| {
                let l = TcpListener::bind(("0.0.0.0", port)).expect("bind a listener");
                l.set_nonblocking(true).expect("a non-blocking listener");
                (port, l)
            })
            .collect();
        ready_tx.send(()).expect("signal the listeners are bound");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            for (port, l) in &listeners {
                if l.accept().is_ok() {
                    return Some(*port);
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    });
    ready_rx.recv().expect("the listener thread bound its sockets");
    let target = SocketAddr::from((pair.b_addr, 80));
    let connected = crate::common::traffic::in_ns(&pair.a, move || {
        TcpStream::connect_timeout(&target, Duration::from_secs(3)).is_ok()
    });
    let port = accepted.join().expect("the listener thread panicked");

    assert!(connected, "the connection to port 80 is accepted somewhere");
    assert_eq!(port, Some(3128), "the listener on 3128 gets the connection to port 80");
    Ok(())
}

/// #983: a raw `NatExpr`'s address and port reach the kernel, and a caller
/// that loaded the registers itself is not loaded over.
#[tokio::test]
async fn a_raw_nat_expr_carries_its_address_and_port() -> nlink::Result<()> {
    use nlink::netlink::nftables::{Expr, NatExpr, Register};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_chain_nat", "nft_nat");
    let (ns, nft) = ruleset(
        "rg-nftrawnat",
        "table ip t {\n chain pre { type nat hook prerouting priority -100; }\n}\n",
    )?;
    let dnat = || NatExpr::dnat(Family::Ip).addr(Ipv4Addr::new(10, 0, 0, 9)).port(8080);

    nft.add_rule(
        Rule::new("t", "pre")
            .family(Family::Ip)
            .match_tcp_dport(80)
            .expr(Expr::Nat(dnat())),
    )
    .await?;
    // The caller's own loads, of another address and port, stand.
    nft.add_rule(
        Rule::new("t", "pre")
            .family(Family::Ip)
            .match_tcp_dport(81)
            .expr(Expr::Immediate {
                dreg: Register::R0,
                data: vec![10, 0, 0, 7],
            })
            .expr(Expr::Immediate {
                dreg: Register::R1,
                data: 9090u16.to_be_bytes().to_vec(),
            })
            .expr(Expr::Nat(dnat())),
    )
    .await?;

    let chain = ns.exec("nft", &["list", "chain", "ip", "t", "pre"])?;
    let rules: Vec<&str> = chain.lines().map(str::trim).filter(|l| l.contains("dnat")).collect();
    assert_eq!(
        rules,
        ["tcp dport 80 dnat to 10.0.0.9:8080", "tcp dport 81 dnat to 10.0.0.7:9090"],
        "{chain}"
    );
    Ok(())
}

/// #984: two adjacent ranges in an anonymous map read back as two ranges.
/// nft writes them as start, start, end; the first start was closed at the
/// top of the key space.
#[tokio::test]
async fn adjacent_ranges_in_an_anonymous_map_read_back_as_two_ranges() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (_ns, nft) = ruleset(
        "rg-nftadjacent",
        "table ip t {\n chain a { }\n chain b { }\n chain c {\n  ip daddr vmap { 10.0.0.0/24 : jump a, 10.0.1.0/24 : jump b }\n }\n}\n",
    )?;
    let sets = nft.list_sets_in("t", Family::Ip).await?;
    let map = sets
        .iter()
        .find(|s| s.name.starts_with("__map"))
        .expect("the rule's anonymous map is listed");

    let elements = nft.list_set_elements("t", &map.name, Family::Ip).await?;

    let first = elements
        .iter()
        .find(|e| e.key() == [10, 0, 0, 0])
        .expect("the range that starts at 10.0.0.0 is listed");
    let second = elements.iter().find(|e| e.key() == [10, 0, 1, 0]);
    assert!(
        second.is_some_and(|e| e.key_end() == Some(&[10, 0, 1, 255][..])),
        "the second range is 10.0.1.0-10.0.1.255: {elements:?}"
    );
    assert_eq!(
        first.key_end(),
        Some(&[10, 0, 0, 255][..]),
        "the first range ends at 10.0.0.255"
    );
    assert_eq!(elements.len(), 2, "{elements:?}");
    Ok(())
}

/// #988: a `LogExpr` with options that do not go together is refused. The
/// encoder wrote the nflog half or the syslog half and dropped the other.
#[tokio::test]
async fn a_log_expr_whose_options_do_not_go_together_is_refused() -> nlink::Result<()> {
    use nlink::netlink::nftables::LogFlags;
    require_root!();
    nlink::require_modules!("nf_tables", "nft_log", "nfnetlink_log");
    let (ns, nft) = ruleset("rg-nftlog", "table ip t {\n chain a { }\n}\n")?;
    let log = |expr: LogExpr| Rule::new("t", "a").family(Family::Ip).expr(expr);

    // A snaplen and a queue threshold belong to a group, and none is set;
    // a level and flags belong to the syslog kind, and a group makes it
    // nflog.
    for (mixed, says) in [
        (LogExpr::new().snaplen(64).queue_threshold(10), "need an nflog group"),
        (LogExpr::new().queue_threshold(10), "a queue threshold needs an nflog group"),
        (LogExpr::new().group(2).level(LogLevel::Info), "an nflog log, which takes no level"),
        (LogExpr::new().group(2).flags(LogFlags::TCP_SEQUENCE), "which takes no flags"),
    ] {
        let refused = nft
            .add_rule(log(mixed.clone()))
            .await
            .expect_err("a log of both kinds is refused");
        assert!(refused.to_string().contains(says), "{mixed:?}: {refused}");
        // The same through a transaction, which a declared rule uses.
        let refused = nft
            .transaction()
            .add_rule(log(mixed.clone()))
            .commit(&nft)
            .await
            .expect_err("a log of both kinds is refused in a transaction");
        assert!(refused.to_string().contains(says), "{mixed:?}: {refused}");
    }
    let listed = ns.exec("nft", &["list", "chain", "ip", "t", "a"])?;
    assert!(!listed.contains("log"), "nothing was installed: {listed}");

    // Each kind with its own options installs, and reads back as declared.
    let whole = [
        LogExpr::new().prefix("in: ").level(LogLevel::Info).flags(LogFlags::TCP_SEQUENCE),
        LogExpr::new().prefix("q: ").group(2).snaplen(64).queue_threshold(10),
        LogExpr::new().group(7),
        LogExpr::new(),
    ];
    for expr in &whole {
        nft.add_rule(log(expr.clone())).await?;
    }
    let back: Vec<LogExpr> = nft
        .list_rules("t", Family::Ip)
        .await?
        .iter()
        .flat_map(|rule| rule.expressions())
        .filter_map(|expr| match expr {
            nlink::netlink::nftables::RuleExpr::Log(log) => Some(log),
            _ => None,
        })
        .collect();
    assert_eq!(back, whole, "each log reads back with the options it was given");
    let listed = ns.exec("nft", &["list", "chain", "ip", "t", "a"])?;
    assert!(
        listed.contains("log prefix \"q: \" group 2 snaplen 64 queue-threshold 10"),
        "{listed}"
    );
    Ok(())
}

/// #982: a snapshot taken while another process creates and deletes tables
/// does not fail on what disappeared under it. The walk lists a table's
/// sets, then asks for each set's elements by name; a table or set deleted
/// in between answered `ENOENT`, which the snapshot returned, and which
/// ended a resync stream in the very situation resync is for. Only "the
/// dump was interrupted", after several tries, is an answer here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_snapshot_survives_tables_deleted_under_it() -> nlink::Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftsnaprace",
        "table ip keep {\n set s { type ipv4_addr; elements = { 10.0.0.1 } }\n}\n",
    )?;

    // Another connection churns: a table with a set and an anonymous set
    // behind a rule, created and deleted, over and over.
    let churn: Connection<Nftables> = Connection::new_in(ns.name())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let churning = tokio::spawn(async move {
        let set = Set::new("churn", "s").family(Family::Ip).key_type(SetKeyType::Ipv4Addr);
        let mut rounds = 0u32;
        while !stopped.load(Ordering::Relaxed) {
            churn.add_table("churn", Family::Ip).await?;
            churn.add_set(set.clone()).await?;
            churn
                .add_set_elements(&set, &[SetElement::ipv4(Ipv4Addr::new(10, 0, 0, 2))])
                .await?;
            churn.del_table("churn", Family::Ip).await?;
            rounds += 1;
        }
        Ok::<u32, nlink::Error>(rounds)
    });

    let mut failures = Vec::new();
    let mut interrupted = 0;
    for _ in 0..400 {
        match nlink::netlink::nftables::nftables_snapshot(&nft).await {
            Ok(events) => assert!(!events.is_empty(), "the table that stays is in every snapshot"),
            Err(e) if e.is_dump_interrupted() => interrupted += 1,
            Err(e) => failures.push(e.to_string()),
        }
    }
    stop.store(true, Ordering::Relaxed);
    let rounds = churning.await.expect("the churn task ran")?;

    // A few rounds are enough to say the churn ran; how many fit beside
    // 400 snapshots depends on the machine.
    assert!(rounds >= 5, "the ruleset was churned under the snapshots ({rounds} rounds)");
    failures.dedup();
    assert!(
        failures.is_empty(),
        "a snapshot fails only as an interrupted dump ({interrupted} were): {} failed, like {:?}",
        failures.len(),
        failures.first()
    );
    Ok(())
}

/// The table of the #985 tests: a base chain `input` whose rules jump and
/// go to the regular chain `svc`, and a verdict map whose element jumps to
/// it. `comment` is `svc`'s comment; `jumping` whether `input` still jumps.
fn jump_table(comment: &str, jumping: bool) -> nlink::netlink::nftables::config::NftablesConfig {
    jump_table_in(comment, jumping, nlink::netlink::nftables::config::TableMode::Owned)
}

/// [`jump_table`], in a table of the given mode.
fn jump_table_in(
    comment: &str,
    jumping: bool,
    mode: nlink::netlink::nftables::config::TableMode,
) -> nlink::netlink::nftables::config::NftablesConfig {
    use nlink::netlink::nftables::config::NftablesConfig;
    use nlink::netlink::nftables::types::PacketField;
    use nlink::netlink::nftables::{ChainName, FilterHook};
    let comment = comment.to_string();
    let svc = || ChainName::new("svc").expect("a chain name");
    NftablesConfig::new().table("t", Family::Inet, move |t| {
        let t = t
            .mode(mode)
            .chain("input", |c| c.base(BaseChain::filter(FilterHook::Input, Priority::Filter)))
            .chain("svc", move |c| c.comment(comment))
            .set("ports", |s| {
                let s = s.key_type(SetKeyType::InetService).vmap();
                if jumping {
                    s.element(SetElement::port(53).verdict(Verdict::JumpTo(svc())))
                } else {
                    s
                }
            })
            .rule_keyed("svc", "ok", |r| r.match_tcp_dport(22).accept());
        if jumping {
            t.rule_keyed("input", "first", |r| r.match_tcp_dport(1).accept())
                .rule_keyed("input", "jump", |r| r.match_tcp_dport(80).jump(svc()))
                .rule_keyed("input", "goto", |r| r.match_tcp_dport(81).goto(svc()))
                .rule_keyed("input", "map", |r| r.vmap(PacketField::UdpDport, "ports"))
                .rule_keyed("input", "last", |r| r.match_tcp_dport(2).accept())
        } else {
            t.rule_keyed("input", "first", |r| r.match_tcp_dport(1).accept())
                .rule_keyed("input", "jump", |r| r.match_tcp_dport(80).accept())
                .rule_keyed("input", "last", |r| r.match_tcp_dport(2).accept())
        }
    })
}

/// #985: a regular chain that other rules jump to can be recreated. Its
/// `DELCHAIN` was sent while the rules in other chains, and the verdict
/// map elements, that jump to it were still there, and the kernel refuses
/// to delete a chain in use: every apply failed with `EBUSY`. They move
/// out of its way and back, as they do for a recreated set, and the chain
/// they are in keeps its order.
#[tokio::test]
async fn a_chain_other_rules_jump_to_is_recreated() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::NftDiffOptions;
    require_root!();
    nlink::require_modules!("nf_tables");
    let ns = TestNamespace::new("rg-nftjumprecreate")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    let on = NftDiffOptions::default().recreate_on_comment_change(true);
    let rules = |chain: &str| -> nlink::Result<Vec<String>> {
        let listed = ns.exec("nft", &["list", "chain", "inet", "t", chain])?;
        Ok(listed
            .lines()
            .map(str::trim)
            .filter(|l| l.contains("dport"))
            .map(|l| l.split(" comment ").next().unwrap_or(l).to_string())
            .collect())
    };

    // A → B → C: the comment changes twice, each a recreate; then the
    // chain becomes one nothing jumps to, its comment changing with it.
    let steps = [
        jump_table("one", true),
        jump_table("two", true),
        jump_table("three", true),
        jump_table("four", false),
    ];
    for (i, step) in steps.iter().enumerate() {
        let diff = step.diff_with_options(&nft, &on).await?;
        if i > 0 {
            let recreated = diff.chains().filter(|c| c.op() == "recreate").count();
            assert_eq!(recreated, 1, "step {i} recreates the chain:\n{diff}");
            assert!(diff.blocked.is_empty(), "step {i}: {:?}", diff.blocked);
        }
        if i == 1 {
            // One change, the chain, and under it what moves for it: its
            // own rule, the two rules that jump to it, and the map's
            // element, out and back.
            use nlink::netlink::nftables::config::Change;
            let chains: Vec<_> = diff.chains().collect();
            let [Change::Recreate { cascade, .. }] = chains[..] else {
                panic!("one chain recreate:\n{diff}");
            };
            assert_eq!((diff.change_count(), cascade.len()), (1, 5), "{diff}");
            let shown = diff.to_string();
            assert_eq!(shown.matches("the chain it jumps to is recreated").count(), 2, "{shown}");
        }
        diff.apply(&nft)
            .await
            .unwrap_or_else(|e| panic!("step {i}: the apply failed: {e}\n{diff}"));
        let again = step.diff_with_options(&nft, &on).await?;
        assert!(again.is_empty(), "step {i}: the second diff is not empty:\n{again}");

        let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
        let comment = ["one", "two", "three", "four"][i];
        assert!(listed.contains(&format!("comment \"{comment}\"")), "step {i}:\n{listed}");
        assert_eq!(rules("svc")?, ["tcp dport 22 accept"], "step {i}");
        let want: &[&str] = if i < 3 {
            &[
                "tcp dport 1 accept",
                "tcp dport 80 jump svc",
                "tcp dport 81 goto svc",
                "udp dport vmap @ports",
                "tcp dport 2 accept",
            ]
        } else {
            &["tcp dport 1 accept", "tcp dport 80 accept", "tcp dport 2 accept"]
        };
        assert_eq!(rules("input")?, want, "step {i}: `input` keeps its rules, in order");
        let element = if i < 3 { "53 : jump svc" } else { "" };
        assert_eq!(
            listed.contains("53 : jump svc"),
            !element.is_empty(),
            "step {i}: the map's element:\n{listed}"
        );
    }
    Ok(())
}

/// #985: what nlink cannot move out of the way is said before anything is
/// sent. A rule someone else wrote that jumps to the chain refuses the
/// recreate, by name, where the kernel's answer was a bare `EBUSY` for the
/// whole batch; and a map nobody declared lets go of the chain before it
/// is deleted.
#[tokio::test]
async fn a_chain_recreate_says_what_holds_the_chain() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::{Blocked, NftDiffOptions};
    require_root!();
    nlink::require_modules!("nf_tables");
    let ns = TestNamespace::new("rg-nftjumpheld")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    let on = NftDiffOptions::default().recreate_on_comment_change(true);
    jump_table("one", true).diff(&nft).await?.apply(&nft).await?;

    // A map nobody declared, jumping to the chain: the apply deletes it,
    // and the chain with it in the same batch.
    ns.exec("nft", &["add", "map", "inet", "t", "theirs", "{ type inet_service : verdict; }"])?;
    ns.exec("nft", &["add", "element", "inet", "t", "theirs", "{ 99 : jump svc }"])?;
    let two = jump_table("two", true);
    let diff = two.diff_with_options(&nft, &on).await?;
    diff.apply(&nft)
        .await
        .unwrap_or_else(|e| panic!("the apply failed with an undeclared map holding the chain: {e}\n{diff}"));
    let again = two.diff_with_options(&nft, &on).await?;
    assert!(again.is_empty(), "{again}");
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(listed.contains("comment \"two\"") && !listed.contains("theirs"), "{listed}");

    // A rule nlink did not write, jumping to the chain.
    ns.exec("nft", &["add", "rule", "inet", "t", "input", "tcp", "dport", "99", "jump", "svc"])?;
    let three = jump_table("three", true);
    let diff = three.diff_with_options(&nft, &on).await?;
    assert!(
        diff.blocked.iter().any(|b| matches!(b, Blocked::Bound { rules, .. } if rules.len() == 1)),
        "the foreign rule blocks the recreate: {:?}\n{diff}",
        diff.blocked
    );
    let refused = diff.apply(&nft).await.expect_err("a blocked diff does not apply");
    assert!(
        refused.is_not_supported() && refused.to_string().contains("svc") && !refused.is_busy(),
        "refused before the kernel is asked, naming the chain: {refused}"
    );
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(listed.contains("comment \"two\""), "nothing was changed:\n{listed}");
    Ok(())
}

/// #985, #989: the two holders of a recreated chain the diff did not see,
/// each said before anything is sent, where the kernel's answer was a bare
/// `EBUSY` for the whole batch: the anonymous verdict map of a rule nlink
/// did not write, and, in a shared table, a map nobody declared, which the
/// apply leaves in place. The kernel counts each element that jumps to the
/// chain as a use of it.
#[tokio::test]
async fn a_chain_recreate_sees_the_maps_that_jump_to_it() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::{Blocked, NftDiffOptions, NftItem, TableMode};
    require_root!();
    nlink::require_modules!("nf_tables");
    let ns = TestNamespace::new("rg-nftjumpmaps")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    let on = NftDiffOptions::default().recreate_on_comment_change(true);
    let svc = |b: &Blocked| match b {
        Blocked::Bound {
            item: NftItem::Chain { name, .. },
            rules,
        } => name == "svc" && rules.len() == 1,
        Blocked::HeldByMap {
            item: NftItem::Chain { name, .. },
            maps,
        } => name == "svc" && maps == &["theirs"],
        _ => false,
    };
    jump_table("one", true).diff(&nft).await?.apply(&nft).await?;

    // A rule nlink did not write, whose anonymous map jumps to the chain.
    let vmap = ["add", "rule", "inet", "t", "input", "udp", "dport", "vmap", "{ 98 : jump svc }"];
    ns.exec("nft", &vmap)?;
    let diff = jump_table("two", true).diff_with_options(&nft, &on).await?;
    assert!(diff.blocked.iter().any(svc), "the foreign rule blocks it: {:?}\n{diff}", diff.blocked);
    let refused = diff.apply(&nft).await.expect_err("a blocked diff does not apply");
    assert!(
        refused.is_not_supported() && refused.to_string().contains("svc") && !refused.is_busy(),
        "refused before the kernel is asked, naming the chain: {refused}"
    );
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(listed.contains("comment \"one\""), "nothing was changed:\n{listed}");
    // Without that rule, the recreate goes through.
    ns.exec("nft", &["flush", "chain", "inet", "t", "input"])?;
    jump_table("two", true).diff_with_options(&nft, &on).await?.apply(&nft).await?;

    // In a shared table, a map nobody declared stays, and holds the chain.
    let shared = |comment| jump_table_in(comment, true, TableMode::Shared);
    shared("two").diff_with_options(&nft, &on).await?.apply(&nft).await?;
    ns.exec("nft", &["add", "map", "inet", "t", "theirs", "{ type inet_service : verdict; }"])?;
    ns.exec("nft", &["add", "element", "inet", "t", "theirs", "{ 99 : jump svc }"])?;
    let diff = shared("three").diff_with_options(&nft, &on).await?;
    assert!(diff.blocked.iter().any(svc), "the map blocks it: {:?}\n{diff}", diff.blocked);
    let refused = diff.apply(&nft).await.expect_err("a blocked diff does not apply");
    assert!(
        refused.is_not_supported() && refused.to_string().contains("theirs") && !refused.is_busy(),
        "refused before the kernel is asked, naming the map: {refused}"
    );
    // Its element gone, the map stays and the recreate goes through.
    ns.exec("nft", &["delete", "element", "inet", "t", "theirs", "{ 99 }"])?;
    let three = shared("three");
    three.diff_with_options(&nft, &on).await?.apply(&nft).await?;
    let again = three.diff_with_options(&nft, &on).await?;
    assert!(again.is_empty(), "{again}");
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(listed.contains("comment \"three\"") && listed.contains("theirs"), "{listed}");
    Ok(())
}

/// #986: a ct helper declared without an `l3proto` converges in every
/// kind of table that takes one. The kernel dumps the families it found
/// the helper for, not what it was sent: in a bridge table that is `inet`
/// (sent as the table's own family), which read back as an `l3proto`
/// nobody declared, so the helper was recreated on every apply. (A netdev
/// table takes no ct helper on 6.12: `EPROTO`, for nft too.)
#[tokio::test]
async fn a_ct_helper_without_an_l3proto_converges_in_every_table() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::NftablesConfig;
    use nlink::netlink::nftables::object::{CtHelperObject, ObjectConfig, ObjectState};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_ct", "nf_conntrack_ftp");
    let ns = TestNamespace::new("rg-ncthelperl3")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;

    let helper = || ObjectConfig::CtHelper(CtHelperObject::new("ftp", 6));
    let mut failures = Vec::new();
    for family in [Family::Inet, Family::Ip, Family::Ip6, Family::Bridge] {
        let config = NftablesConfig::new().table("h", family, |t| t.object("ftp-std", helper()));
        let outcome = crate::common::converge::converges(&nft, &config, false).await;
        if let Err(why) = outcome {
            failures.push(format!("{family}: {why}"));
        }
        // And it reads back as it was declared, with no family.
        let read = nft.list_objects_in("h", family).await?;
        let state = read.first().map(|o| o.state.clone());
        let want = ObjectState::CtHelper(CtHelperObject::new("ftp", 6));
        if state.as_ref() != Some(&want) {
            failures.push(format!("{family}: reads back as {state:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // nft lists them alike: an `l3proto` only where one was declared.
    let listed = ns.exec("nft", &["list", "ruleset"])?;
    assert_eq!(listed.matches("type \"ftp\" protocol tcp").count(), 4, "{listed}");
    Ok(())
}

/// A table whose `out` chain adds every destination to `seen`. `set` are
/// the statements the set gives each element, `rule` those the dynset
/// names; `keyed` whether the rule is declared with a key.
fn seen_table(
    set: &[nlink::netlink::nftables::ElementStatement],
    rule: &[nlink::netlink::nftables::ElementStatement],
    keyed: bool,
) -> nlink::netlink::nftables::config::NftablesConfig {
    use nlink::netlink::nftables::config::NftablesConfig;
    use nlink::netlink::nftables::types::PacketField;
    use nlink::netlink::nftables::{DynsetExpr, DynsetOp, FilterHook, Register};
    let (set, rule) = (set.to_vec(), rule.to_vec());
    NftablesConfig::new().table("t", Family::Inet, move |t| {
        let dynset = rule
            .iter()
            .cloned()
            .fold(DynsetExpr::new(DynsetOp::Add, "seen", Register::R0), DynsetExpr::statement);
        let t = t
            .chain("out", |c| c.base(BaseChain::filter(FilterHook::Output, Priority::Filter)))
            .set("seen", move |s| {
                let s = s.key_type(SetKeyType::Ipv4Addr).dynamic().size(1024);
                set.iter().cloned().fold(s, |s, statement| s.statement(statement))
            });
        if keyed {
            t.rule_keyed("out", "seen", move |r| r.dynset(PacketField::Ip4Daddr, dynset))
        } else {
            t.rule("out", move |r| r.dynset(PacketField::Ip4Daddr, dynset))
        }
    })
}

/// #987 said a dynset that names the statements its set already gives
/// every element never converges, because the kernel would not dump them.
/// Read, not run: on 6.12 the kernel dumps a dynset's own statements
/// whatever its set declares, and this holds. It is the test the issue
/// asked for, on the shape no test had: a set with statements of its own
/// and a dynset with some too, the same and then with another rate.
#[tokio::test]
async fn a_dynset_repeating_its_sets_statements_converges() -> nlink::Result<()> {
    use nlink::netlink::nftables::{ElementStatement, LimitExpr, LimitUnit};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_limit");
    let counter = [ElementStatement::Counter];
    let limit = |rate| [ElementStatement::Limit(LimitExpr::packets(rate, LimitUnit::Second))];
    let mut failures = Vec::new();
    for keyed in [true, false] {
        let ns = TestNamespace::new("rg-nftdynsame")?;
        crate::common::traffic::lo_up(&ns).await?;
        let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
        // The set's alone, the same on both, and back.
        let steps = [
            seen_table(&counter, &[], keyed),
            seen_table(&counter, &counter, keyed),
            seen_table(&counter, &[], keyed),
            seen_table(&counter, &counter, keyed),
        ];
        let wanted = ["add @seen { ip daddr }", "add @seen { ip daddr counter }"];
        for (i, step) in steps.iter().enumerate() {
            if let Err(why) = crate::common::converge::converges(&nft, step, false).await {
                failures.push(format!("keyed={keyed} step {i}: {why}"));
            }
            let listed = ns.exec("nft", &["list", "chain", "inet", "t", "out"])?;
            let want = wanted[i % 2];
            if !listed.lines().any(|l| l.trim() == want || l.trim().starts_with(&format!("{want} comment"))) {
                failures.push(format!("keyed={keyed} step {i}: nft lists\n{listed}"));
            }
        }
        // The elements the rule adds count, once.
        crate::common::traffic::send_udp(&ns, &["127.0.0.1:9"], 3);
        let listed = ns.exec("nft", &["list", "set", "inet", "t", "seen"])?;
        if !listed.contains("127.0.0.1 counter packets") || listed.contains("packets 0") {
            failures.push(format!("keyed={keyed}: the element does not count:\n{listed}"));
        }
    }

    // Statements of the set's kind with another value: the dynset's are
    // read back as declared, so a changed rate is seen and applied.
    let ns = TestNamespace::new("rg-nftdynrate")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    for (i, rate) in [20, 30].into_iter().enumerate() {
        let step = seen_table(&limit(10), &limit(rate), true);
        if let Err(why) = crate::common::converge::converges(&nft, &step, false).await {
            failures.push(format!("rate step {i}: {why}"));
        }
        let listed = ns.exec("nft", &["list", "chain", "inet", "t", "out"])?;
        if !listed.contains(&format!("limit rate {rate}/second")) {
            failures.push(format!("rate step {i}: nft lists\n{listed}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

// ---------------------------------------------------------------------
// #989: the smaller findings. Each was read in the code, not run; each
// test here failed before its fix unless it says otherwise.
// ---------------------------------------------------------------------

/// #989: a range of one mark is an element. `mark_range(7, 7)` was refused
/// ("range end [] is not at or after its start"): the host-order swap
/// drops an end equal to its start, and the check then compared with an
/// empty end.
#[tokio::test]
async fn a_range_of_one_mark_goes_into_an_interval_set() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftmarkone",
        "table ip t {\n set m { type mark; flags interval; }\n}\n",
    )?;
    let set = Set::new("t", "m").family(Family::Ip).key_type(SetKeyType::Mark).interval();

    nft.add_set_elements(&set, &[SetElement::mark_range(7, 7), SetElement::mark_range(0x10, 0x20)])
        .await?;

    let listed = ns.exec("nft", &["list", "set", "ip", "t", "m"])?;
    assert!(
        listed.contains("elements = { 0x00000007, 0x00000010-0x00000020 }"),
        "{listed}"
    );
    assert_eq!(
        nft.list_set_elements("t", "m", Family::Ip).await?,
        [SetElement::mark(7), SetElement::mark_range(0x10, 0x20)]
    );
    nft.del_set_elements(&set, &[SetElement::mark_range(7, 7)]).await?;
    assert_eq!(
        nft.list_set_elements("t", "m", Family::Ip).await?,
        [SetElement::mark_range(0x10, 0x20)]
    );
    Ok(())
}

/// #989: a deleted object's event has the key its creation had. The
/// kernel's delete notification carries the object's type and no data, so
/// the event's object had no type nlink knew, and its key matched nothing.
#[tokio::test]
async fn a_deleted_objects_event_has_the_key_of_its_creation() -> nlink::Result<()> {
    use nlink::netlink::nftables::object::{Object, ObjectType};
    use nlink::netlink::nftables::NftablesEvent;
    use std::time::Duration;
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset("rg-nftdelobjkey", "table ip t {\n}\n")?;
    let watcher: Connection<Nftables> = Connection::new_in(ns.name())?;
    watcher.subscribe_all()?;
    let mut events = watcher.events().await;

    nft.add_object(&Object::counter("t", "c").family(Family::Ip)).await?;
    nft.del_object("t", "c", ObjectType::Counter, Family::Ip).await?;

    let wait = Duration::from_secs(5);
    let created = crate::common::events::expect_event(&mut events, wait, "the counter's NewObject", |e| {
        matches!(e, NftablesEvent::NewObject(o) if o.name == "c")
    })
    .await?;
    let deleted = crate::common::events::expect_event(&mut events, wait, "the counter's DelObject", |e| {
        matches!(e, NftablesEvent::DelObject(o) if o.name == "c")
    })
    .await?;
    let NftablesEvent::DelObject(object) = &deleted else { unreachable!() };
    assert_eq!(object.object_type(), Some(ObjectType::Counter), "{object:?}");
    assert!(created.object_key().is_some());
    assert_eq!(deleted.object_key(), created.object_key());
    Ok(())
}

/// #989: an object is recreated while a map nobody declared still names
/// it. The apply deletes the map, but after the object, whose delete was
/// `EBUSY`. The map is emptied first.
#[tokio::test]
async fn an_object_held_by_an_undeclared_map_is_recreated() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::NftablesConfig;
    use nlink::netlink::nftables::object::ObjectConfig;
    use nlink::netlink::nftables::{LimitExpr, LimitUnit};
    require_root!();
    nlink::require_modules!("nf_tables", "nft_limit");
    let ns = TestNamespace::new("rg-nftobjheld")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    let declared = |rate| {
        NftablesConfig::new().table("t", Family::Inet, move |t| {
            t.object("lim", ObjectConfig::Limit(LimitExpr::packets(rate, LimitUnit::Second)))
        })
    };
    declared(10).diff(&nft).await?.apply(&nft).await?;
    ns.exec("nft", &["add", "map", "inet", "t", "theirs", "{ type ipv4_addr : limit; }"])?;
    ns.exec("nft", &["add", "element", "inet", "t", "theirs", "{ 1.1.1.1 : \"lim\" }"])?;

    let faster = declared(20);
    let diff = faster.diff(&nft).await?;
    diff.apply(&nft)
        .await
        .unwrap_or_else(|e| panic!("the apply failed: {e}\n{diff}"));
    assert!(faster.diff(&nft).await?.is_empty());
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(listed.contains("rate 20/second") && !listed.contains("theirs"), "{listed}");
    Ok(())
}

/// #989: a resync snapshot's set elements are the ones a live event
/// carries. The snapshot paired an interval set's elements into ranges and
/// put a mark set's keys in host order; a live event has the elements as
/// the kernel sends them. A mirror could not match one against the other.
#[tokio::test]
async fn a_snapshots_set_elements_are_what_live_events_carry() -> nlink::Result<()> {
    use nlink::netlink::nftables::{nftables_snapshot, NftablesEvent};
    use std::time::Duration;
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftsnapelems",
        "table ip t {\n set r { type ipv4_addr; flags interval; }\n set m { type mark; }\n}\n",
    )?;
    let watcher: Connection<Nftables> = Connection::new_in(ns.name())?;
    watcher.subscribe_all()?;
    let mut events = watcher.events().await;

    let r = Set::new("t", "r").family(Family::Ip).interval();
    let m = Set::new("t", "m").family(Family::Ip).key_type(SetKeyType::Mark);
    let range = SetElement::ipv4_range(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
    nft.add_set_elements(&r, &[range]).await?;
    nft.add_set_elements(&m, &[SetElement::mark(7)]).await?;

    let sorted = |mut elements: Vec<SetElement>| {
        elements.sort_by(|a, b| a.key().cmp(b.key()));
        elements
    };
    for set in ["r", "m"] {
        let snapshot = nftables_snapshot(&nft).await?;
        let resynced = snapshot
            .into_iter()
            .find_map(|e| match e {
                NftablesEvent::NewSetElements(e) if e.set == set => Some(e),
                _ => None,
            })
            .expect("the snapshot has the set's elements");
        // The kernel announces a range's two elements one event each.
        let mut live = Vec::new();
        while live.len() < resynced.elements.len() {
            let event = crate::common::events::expect_event(
                &mut events,
                Duration::from_secs(5),
                "the set's NewSetElements",
                |e| matches!(e, NftablesEvent::NewSetElements(e) if e.set == set),
            )
            .await?;
            let NftablesEvent::NewSetElements(event) = event else { unreachable!() };
            live.extend(event.elements);
        }
        assert_eq!(resynced.elements.len(), if set == "r" { 2 } else { 1 });
        assert_eq!(
            sorted(resynced.elements),
            sorted(live),
            "set {set}: the snapshot's elements against the live event's"
        );
    }
    Ok(())
}

/// #989: a refused `destroy` says what it was destroying. The describer
/// knew the `DEL*` messages only: "message type 27 inet t", no object on
/// the error and no word on what `EBUSY` means.
#[tokio::test]
async fn a_refused_destroy_names_what_it_was_destroying() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    if !nlink::netlink::nftables::connection::kernel_has_destroy() {
        eprintln!("Skipping test: NFT_MSG_DESTROY* needs kernel 6.3");
        return Ok(());
    }
    let (_ns, nft) = ruleset(
        "rg-nftdestroymsg",
        "table inet t {\n chain c { }\n chain d { jump c\n }\n}\n",
    )?;

    let refused = nft
        .transaction()
        .destroy_chain("t", "c", Family::Inet)
        .commit(&nft)
        .await
        .expect_err("a chain a rule jumps to cannot be destroyed");

    let said = refused.to_string();
    assert!(refused.is_busy(), "{said}");
    assert!(said.contains("destroy chain inet t/c"), "{said}");
    assert!(said.contains("something still uses it"), "{said}");
    assert!(
        matches!(refused.object(), Some(nlink::ErrorObject::NftChain { name, .. }) if name == "c"),
        "{:?}",
        refused.object()
    );
    Ok(())
}

/// #989: a priority's name is the number nft gives it in that family. In a
/// bridge table `filter` is -200, `dstnat` -300 and `srcnat` 300; nlink
/// sent the ip numbers (0, -100, 100) whatever the family, so a bridge
/// chain declared `Priority::Filter` ran after the ones nft calls filter.
#[tokio::test]
async fn a_priority_name_is_its_familys_number() -> nlink::Result<()> {
    use nlink::netlink::nftables::config::NftablesConfig;
    use nlink::netlink::nftables::FilterHook;
    require_root!();
    nlink::require_modules!("nf_tables");
    let ns = TestNamespace::new("rg-nftpriofam")?;
    let nft: Connection<Nftables> = Connection::new_in(ns.name())?;
    let chains = [
        ("pre", FilterHook::Prerouting, Priority::DstNat, "dstnat"),
        ("in", FilterHook::Input, Priority::Filter, "filter"),
        ("post", FilterHook::Postrouting, Priority::SrcNat, "srcnat"),
    ];
    for family in [Family::Bridge, Family::Ip] {
        nft.add_table("p", family).await?;
        for (name, hook, priority, _) in chains.clone() {
            let base = BaseChain::filter(hook, priority);
            nft.add_chain(Chain::new("p", name)?.family(family).base(base)).await?;
        }
        let listed = ns.exec("nft", &["list", "table", &family.to_string(), "p"])?;
        for (name, _, _, word) in &chains {
            assert!(
                listed.contains(&format!("priority {word};")),
                "{family} {name}: nft does not list `priority {word}`:\n{listed}"
            );
        }
    }
    // And it is read back by that name, and declared, it converges.
    let read = nft.list_chains_in("p", Family::Bridge).await?;
    let input = read.iter().find(|c| c.name == "in").expect("the chain");
    assert_eq!(input.priority, Some(-200));
    let declared = NftablesConfig::new().table("q", Family::Bridge, |t| {
        t.chain("in", |c| c.base(BaseChain::filter(FilterHook::Input, Priority::Filter)))
    });
    crate::common::converge::converges(&nft, &declared, false)
        .await
        .map_err(nlink::Error::invalid_message)?;
    // The number nft calls `filter` there is the same chain.
    let numbered = NftablesConfig::new().table("q", Family::Bridge, |t| {
        t.chain("in", |c| c.base(BaseChain::filter(FilterHook::Input, Priority::Custom(-200))))
    });
    assert!(numbered.diff(&nft).await?.is_empty());
    Ok(())
}

/// #989: what the kernel could never take is refused when the rule or the
/// set is built into a message, with a reason, not sent as something else:
/// a queue range of all 65536 queues (whose count wrapped to "queue 0"), a
/// NAT expression for a family that has no addresses (a debug build
/// panicked), and a set's GC interval past the 32 bits of milliseconds it
/// is sent in (sent as 49.7 days). A `socket cgroupv2` carries its level
/// since #989: `nftables_statements` installs one.
#[tokio::test]
async fn what_the_kernel_cannot_take_is_refused_with_a_reason() -> nlink::Result<()> {
    use nlink::netlink::nftables::{Expr, NatExpr, QueueExpr};
    use std::time::Duration;
    require_root!();
    nlink::require_modules!("nf_tables");
    let (ns, nft) = ruleset(
        "rg-nftrefused",
        "table inet t {\n chain c { type filter hook output priority 0;\n }\n}\n",
    )?;
    let rule = || Rule::new("t", "c").family(Family::Inet);
    let refused = |outcome: nlink::Result<()>, what: &str| {
        let e = outcome.expect_err(what);
        assert!(e.to_string().contains(what), "{what}: {e}");
    };

    refused(nft.add_rule(rule().expr(QueueExpr::range(0, 65535))).await, "queue");
    refused(nft.add_rule(rule().expr(Expr::Nat(NatExpr::snat(Family::Inet)))).await, "nat");
    let days = |n: u64| Duration::from_secs(n * 86_400);
    let set = |gc| Set::new("t", "s").family(Family::Inet).timeout(days(1)).gc_interval(gc);
    refused(nft.add_set(set(days(50))).await, "gc interval");
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(!listed.contains("queue") && !listed.contains("set s"), "nothing was installed:\n{listed}");

    // The widest of each that fits is installed.
    nft.add_rule(rule().expr(QueueExpr::range(1, 65535))).await?;
    nft.add_set(set(days(49))).await?;
    let listed = ns.exec("nft", &["list", "table", "inet", "t"])?;
    assert!(listed.contains("1-65535") && listed.contains("gc-interval 49d"), "{listed}");
    Ok(())
}
