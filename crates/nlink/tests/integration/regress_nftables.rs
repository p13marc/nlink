//! Regression tests for the nftables findings of the 2026-12-12
//! pre-release review (#1019).
//!
//! Each test states what should hold; the assertion a known bug breaks is a
//! `known_bug!` naming its issue. Rulesets are installed and read back
//! through `nft`, which is 1.0.6 in CI and newer on a developer's host.

use std::net::Ipv4Addr;

use nlink::netlink::nftables::{
    Family, LogExpr, LogLevel, RedirExpr, Rule, Set, SetElement, SetKeyType,
};
use nlink::netlink::{Connection, Nftables};

use crate::common::TestNamespace;
use crate::common::known_bug::said;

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

/// #980: one `add_set_elements` call with 5000 elements adds 5000. The
/// element nest passed 64 KiB, its length was clamped, and the kernel read
/// the rest as top-level attributes: an error naming a missing table, or
/// `Ok` with 4095 elements.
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
    let elements: Vec<SetElement> = (0..5000u32)
        .map(|i| SetElement::ipv4(Ipv4Addr::from(0x0a00_0000 + i)))
        .collect();

    let added = nft.add_set_elements(&set, &elements).await;

    let listed = ns.exec("nft", &["-j", "list", "set", "ip", "t", "s"])?;
    let listed: serde_json::Value = serde_json::from_str(&listed).expect("nft prints JSON");
    let held = listed["nftables"]
        .as_array()
        .and_then(|objects| objects.iter().find_map(|o| o["set"]["elem"].as_array()))
        .map_or(0, Vec::len);
    known_bug!(
        980,
        added.is_ok() && held == 5000,
        "5000 elements added in one call are in the set (got {}; nft lists {held})",
        said(&added)
    );
    Ok(())
}

/// #981: a catch-all element reads back with its data. The read built it
/// from its flags alone.
#[tokio::test]
async fn a_catch_all_map_element_reads_back_with_its_verdict() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables");
    let (_ns, nft) = ruleset(
        "rg-nftcatchall",
        "table ip t {\n map m { type ipv4_addr : verdict; elements = { 1.1.1.1 : accept, * : drop } }\n}\n",
    )?;

    let elements = nft.list_set_elements("t", "m", Family::Ip).await?;

    assert_eq!(elements.len(), 2, "both elements are listed: {elements:?}");
    let catch_all = elements
        .iter()
        .find(|e| e.is_catchall())
        .expect("the catch-all element is listed as one");
    known_bug!(
        981,
        catch_all.data().is_some(),
        "the catch-all element of `* : drop` has its verdict (it reads {catch_all:?})"
    );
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

    let added = nft
        .add_rule(
            Rule::new("t", "pre")
                .family(Family::Ip)
                .match_tcp_dport(80)
                .expr(RedirExpr::new().port(3128)),
        )
        .await;

    let chain = ns.exec("nft", &["list", "chain", "ip", "t", "pre"])?;
    let rule = chain
        .lines()
        .find(|l| l.contains("redirect"))
        .unwrap_or_default()
        .trim();
    known_bug!(
        983,
        added.is_err() || rule.contains("redirect to :3128"),
        "the rule redirects to port 3128, or is refused (add: {}; nft lists `{rule}`)",
        said(&added)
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
    known_bug!(
        984,
        first.key_end() == Some(&[10, 0, 0, 255][..]),
        "the first range ends at 10.0.0.255 (it ends at {:?})",
        first.key_end()
    );
    Ok(())
}

/// #988: a `LogExpr` with options that do not go together is refused. The
/// encoder wrote the nflog half or the syslog half and dropped the other.
#[tokio::test]
async fn a_log_expr_whose_options_do_not_go_together_is_refused() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_tables", "nft_log", "nfnetlink_log");
    let (ns, nft) = ruleset("rg-nftlog", "table ip t {\n chain a { }\n}\n")?;
    let log = |expr: LogExpr| Rule::new("t", "a").family(Family::Ip).expr(expr);

    // A snaplen and a queue threshold belong to a group, and none is set.
    let groupless = nft
        .add_rule(log(LogExpr::new().snaplen(64).queue_threshold(10)))
        .await;
    let listed = ns.exec("nft", &["list", "chain", "ip", "t", "a"])?;
    known_bug!(
        988,
        groupless.is_err() || listed.contains("snaplen 64"),
        "a snaplen with no group is refused, or kept (add: {}; nft lists `{}`)",
        said(&groupless),
        listed
            .lines()
            .find(|l| l.contains("log"))
            .unwrap_or_default()
            .trim()
    );

    // A level belongs to the syslog kind, and a group makes it nflog.
    let mixed = nft
        .add_rule(log(LogExpr::new().group(2).level(LogLevel::Info)))
        .await;
    known_bug!(
        988,
        mixed.is_err(),
        "a group with a level is refused (add: {})",
        said(&mixed)
    );
    Ok(())
}
