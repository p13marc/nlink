//! Regression tests for the sock_diag, XFRM and conntrack findings of the
//! 2026-12-12 pre-release review (#1019).
//!
//! Each test states what should hold; the assertion a known bug breaks is a
//! `known_bug!` naming its issue. What the kernel holds is read back
//! through `ip xfrm` and `conntrack`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use nlink::netlink::netfilter::{
    ConntrackBuilder, ConntrackStatus, ConntrackTuple, IpProtocol, TcpConntrackState,
};
use nlink::netlink::xfrm::{
    IpsecProtocol, PolicyDirection, XfrmMode, XfrmSaBuilder, XfrmSelector, XfrmSpBuilder,
    XfrmUserTmpl,
};
use nlink::netlink::{Connection, Netfilter, Xfrm};

use crate::common::TestNamespace;
use crate::common::known_bug::said;

/// #969: every netlink socket of a namespace is listed, with its port id
/// and groups. `struct netlink_diag_msg` is 28 bytes and was read as 32, so
/// a socket in no group was dropped and the others were read off by four.
#[cfg(feature = "sockdiag")]
#[tokio::test]
async fn netlink_sockets_are_listed_with_their_port_ids_and_groups() -> nlink::Result<()> {
    use nlink::netlink::{Route, SockDiag};

    require_root!();
    nlink::require_modules!("netlink_diag");
    let ns = TestNamespace::new("rg-nldiag")?;
    let plain: Connection<Route> = Connection::new_in(ns.name())?;
    let subscribed: Connection<Route> = Connection::new_in(ns.name())?;
    subscribed.subscribe_all()?;
    let diag: Connection<SockDiag> = Connection::new_in(ns.name())?;

    let sockets = diag.query_netlink_sockets().await?;

    let by_port = |port: u32| sockets.iter().find(|s| s.portid == port);
    let quiet = by_port(plain.socket().pid());
    let listening = by_port(subscribed.socket().pid());
    known_bug!(
        969,
        quiet.is_some_and(|s| s.groups == 0) && listening.is_some_and(|s| s.groups != 0),
        "both rtnetlink sockets are listed by port id, the subscribed one with its groups \
         (listed {} sockets with port ids {:?})",
        sockets.len(),
        sockets.iter().map(|s| s.portid).collect::<Vec<_>>()
    );
    Ok(())
}

const SRC: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const DST: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

/// An ESP tunnel SA from [`SRC`] to [`DST`].
fn sa(spi: u32) -> XfrmSaBuilder {
    XfrmSaBuilder::new(SRC, DST, spi, IpsecProtocol::Esp)
        .mode(XfrmMode::Tunnel)
        .reqid(1)
        .auth_hmac_sha256(&[0x42u8; 32])
        .encr_aes_cbc(&[0x55u8; 16])
}

/// Whether `ip xfrm state` lists an SA with `spi`.
fn has_sa(ns: &TestNamespace, spi: u32) -> bool {
    let states = ns.exec("ip", &["xfrm", "state"]).expect("ip xfrm state");
    states.contains(&format!("spi {spi:#010x} "))
}

/// #970: an SA installed with a mark can be fetched and deleted. The
/// kernel's lookup includes the mark, and neither call sent it.
#[tokio::test]
async fn an_sa_with_a_mark_can_be_fetched_and_deleted() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("xfrm_user", "esp4");
    let ns = TestNamespace::new("rg-xfrmmark")?;
    let xfrm: Connection<Xfrm> = Connection::new_in(ns.name())?;
    xfrm.add_sa(sa(0x100)).await?;
    xfrm.add_sa(sa(0x200).mark(5, 0xffff_ffff)).await?;
    assert!(
        has_sa(&ns, 0x100) && has_sa(&ns, 0x200),
        "both SAs are installed"
    );

    let fetched = xfrm.get_sa(SRC, DST, 0x200, IpsecProtocol::Esp).await?;
    known_bug!(
        970,
        fetched.is_some(),
        "get_sa finds the SA that carries a mark"
    );

    let deleted = xfrm.del_sa(SRC, DST, 0x200, IpsecProtocol::Esp).await;
    assert!(
        has_sa(&ns, 0x100),
        "the unmarked SA is not what the delete named"
    );
    known_bug!(
        970,
        deleted.is_ok() && !has_sa(&ns, 0x200),
        "del_sa removes the SA that carries a mark (got {})",
        said(&deleted)
    );
    Ok(())
}

/// #970: a policy installed with an `if_id` can be fetched and deleted.
#[tokio::test]
async fn a_policy_with_an_if_id_can_be_fetched_and_deleted() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("xfrm_user", "esp4");
    let ns = TestNamespace::new("rg-xfrmifid")?;
    let xfrm: Connection<Xfrm> = Connection::new_in(ns.name())?;
    let sel = XfrmSelector {
        family: libc::AF_INET as u16,
        ..Default::default()
    };
    let policy = |dir| {
        XfrmSpBuilder::new(sel, dir)
            .priority(100)
            .template(XfrmUserTmpl::match_any(
                SRC,
                DST,
                IpsecProtocol::Esp,
                XfrmMode::Tunnel,
                1,
            ))
    };
    xfrm.add_sp(policy(PolicyDirection::In)).await?;
    xfrm.add_sp(policy(PolicyDirection::Out).if_id(7)).await?;
    let has = |dir: &str| {
        let policies = ns.exec("ip", &["xfrm", "policy"]).expect("ip xfrm policy");
        policies.contains(&format!("dir {dir} "))
    };
    assert!(has("in") && has("out"), "both policies are installed");

    let fetched = xfrm.get_sp(sel, PolicyDirection::Out).await?;
    known_bug!(
        970,
        fetched.is_some(),
        "get_sp finds the policy that carries an if_id"
    );

    let deleted = xfrm.del_sp_if_exists(sel, PolicyDirection::Out).await;
    assert!(has("in"), "the inbound policy is not what the delete named");
    known_bug!(
        970,
        matches!(deleted, Ok(true)) && !has("out"),
        "del_sp_if_exists removes the policy that carries an if_id (got {deleted:?}, still listed: {})",
        has("out")
    );
    Ok(())
}

/// #971: NAT-T encapsulation towards a peer port other than 4500 installs
/// as `espinudp`. nlink chose the non-IKE encapsulation type for it, which
/// the kernel refuses.
#[tokio::test]
async fn nat_t_encapsulation_to_a_peer_port_other_than_4500_installs() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("xfrm_user", "esp4");
    let ns = TestNamespace::new("rg-natt")?;
    let xfrm: Connection<Xfrm> = Connection::new_in(ns.name())?;
    xfrm.add_sa(sa(0x301).nat_t_udp_encap(4500, 4500)).await?;

    let added = xfrm.add_sa(sa(0x300).nat_t_udp_encap(4500, 54321)).await;

    let states = ns.exec("ip", &["xfrm", "state"])?;
    known_bug!(
        971,
        added.is_ok() && states.contains("encap type espinudp sport 4500 dport 54321"),
        "an SA with NAT-T towards port 54321 installs as espinudp (got {})",
        said(&added)
    );
    Ok(())
}

/// What `conntrack -L -f <family>` lists.
fn conntrack_list(ns: &TestNamespace, family: &str) -> String {
    ns.exec("conntrack", &["-L", "-f", family])
        .unwrap_or_else(|e| panic!("conntrack -L -f {family}: {e}"))
}

/// A confirmed UDP entry over IPv6, `fd00::1` to `fd00::2`.
fn udp6_entry() -> ConntrackBuilder {
    let (a, b): (Ipv6Addr, Ipv6Addr) = (
        "fd00::1".parse().expect("an address"),
        "fd00::2".parse().expect("an address"),
    );
    ConntrackBuilder::new_v6(IpProtocol::Udp)
        .orig(ConntrackTuple::v6(a, b).ports(1000, 2000))
        .status(ConntrackStatus::CONFIRMED)
        .timeout(Duration::from_secs(120))
}

/// A confirmed TCP entry over IPv4 from port `sport`.
fn tcp4_entry(sport: u16) -> ConntrackBuilder {
    ConntrackBuilder::new_v4(IpProtocol::Tcp)
        .orig(
            ConntrackTuple::v4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2))
                .ports(sport, 80),
        )
        .status(ConntrackStatus::CONFIRMED | ConntrackStatus::SEEN_REPLY)
        .timeout(Duration::from_secs(120))
}

/// #972: an ICMPv6 conntrack entry installs with its type, code and id.
/// The tuple was written with the ICMPv4 attribute ids.
#[tokio::test]
async fn an_icmpv6_conntrack_entry_installs_with_its_type_code_and_id() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_conntrack", "nf_conntrack_netlink");
    let ns = TestNamespace::new("rg-cticmp6")?;
    let nf: Connection<Netfilter> = Connection::new_in(ns.name())?;
    nf.add_conntrack(udp6_entry()).await?;
    let (a, b): (Ipv6Addr, Ipv6Addr) = (
        "fd00::1".parse().expect("an address"),
        "fd00::2".parse().expect("an address"),
    );

    let added = nf
        .add_conntrack(
            ConntrackBuilder::new_v6(IpProtocol::Icmpv6)
                .orig(ConntrackTuple::v6(a, b).icmp(128, 0, 7))
                .status(ConntrackStatus::CONFIRMED)
                .timeout(Duration::from_secs(120)),
        )
        .await;

    let listed = conntrack_list(&ns, "ipv6");
    assert!(
        listed.contains("sport=1000 dport=2000"),
        "the IPv6 UDP entry is listed: {listed}"
    );
    known_bug!(
        972,
        added.is_ok() && listed.contains("type=128 code=0 id=7"),
        "an ICMPv6 echo entry installs and conntrack lists its type, code and id (got {})",
        said(&added)
    );
    Ok(())
}

/// #973: a TCP entry in `SYN_SENT2` installs in that state. The enum
/// numbered it 10; the kernel's `TCP_CONNTRACK_SYN_SENT2` is 9.
#[tokio::test]
async fn a_tcp_conntrack_entry_in_syn_sent2_installs_in_that_state() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_conntrack", "nf_conntrack_netlink");
    let ns = TestNamespace::new("rg-ctstate")?;
    let nf: Connection<Netfilter> = Connection::new_in(ns.name())?;
    nf.add_conntrack(tcp4_entry(5001).tcp_state(TcpConntrackState::Established))
        .await?;

    let added = nf
        .add_conntrack(tcp4_entry(5002).tcp_state(TcpConntrackState::SynSent2))
        .await;

    let listed = conntrack_list(&ns, "ipv4");
    assert!(
        listed.contains("ESTABLISHED"),
        "the established entry is listed: {listed}"
    );
    known_bug!(
        973,
        added.is_ok() && listed.contains("SYN_SENT2"),
        "an entry created in SynSent2 is listed as SYN_SENT2 (got {})",
        said(&added)
    );
    Ok(())
}

/// #974: `get_conntrack`, documented as "all entries", lists the entries of
/// both families. It dumped `AF_INET` only.
#[tokio::test]
async fn get_conntrack_lists_the_entries_of_both_families() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_conntrack", "nf_conntrack_netlink");
    let ns = TestNamespace::new("rg-ctfamilies")?;
    let nf: Connection<Netfilter> = Connection::new_in(ns.name())?;
    nf.add_conntrack(tcp4_entry(5001).tcp_state(TcpConntrackState::Established))
        .await?;
    nf.add_conntrack(udp6_entry()).await?;
    assert_eq!(
        nf.get_conntrack_v6().await?.len(),
        1,
        "the IPv6 entry is in the table"
    );

    let all = nf.get_conntrack().await?;

    assert!(
        all.iter().any(|e| e.proto == IpProtocol::Tcp),
        "the IPv4 entry is listed"
    );
    known_bug!(
        974,
        all.len() == 2 && all.iter().any(|e| e.proto == IpProtocol::Udp),
        "get_conntrack lists the IPv4 and the IPv6 entry (it lists {})",
        all.len()
    );
    Ok(())
}
