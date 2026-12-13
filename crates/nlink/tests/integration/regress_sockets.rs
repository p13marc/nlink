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
    IpsecProtocol, PolicyDirection, XfrmMode, XfrmPolicyKey, XfrmPolicyType, XfrmSaBuilder,
    XfrmSaKey, XfrmSelector, XfrmSpBuilder, XfrmUserTmpl,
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

    // A port id is unique within a protocol: the first socket of each
    // protocol in a process is bound to the process id.
    let find = |protocol: &str, port: u32| {
        sockets
            .iter()
            .find(|s| s.protocol_name() == protocol && s.portid == port)
    };
    let quiet = find("route", plain.socket().pid());
    let listening = find("route", subscribed.socket().pid());
    assert!(
        quiet.is_some_and(|s| s.groups == 0) && listening.is_some_and(|s| s.groups != 0),
        "both rtnetlink sockets are listed by port id, the subscribed one with its groups \
         (listed {} sockets with port ids {:?})",
        sockets.len(),
        sockets.iter().map(|s| s.portid).collect::<Vec<_>>()
    );
    // The rest of the record is where the header puts it: RTNLGRP_LINK
    // (group 1, the bitmap's lowest bit) among the groups, an inode, and
    // the socket that asked under its own protocol.
    assert!(
        listening.is_some_and(|s| s.groups & 1 == 1) && quiet.is_some_and(|s| s.inode != 0),
        "the subscribed socket is in the link group: {quiet:?} {listening:?}"
    );
    let own = find("sock_diag", diag.socket().pid());
    assert!(
        own.is_some(),
        "the socket that asked is listed as a sock_diag one: {sockets:?}"
    );

    // #1010: the flags. nlink caps the ACKs of every connection, so all
    // three say so, and no socket is memory-mapped.
    use nlink::sockdiag::{FilterKind, NetlinkFilter, NetlinkSocketFlags, SocketFilter, SocketInfo};
    for socket in [quiet, listening, own].into_iter().flatten() {
        let flags = socket.flags.expect("the default query asks for the flags");
        assert!(flags.contains(NetlinkSocketFlags::CAP_ACK), "{socket:?}");
        assert!(!flags.contains(NetlinkSocketFlags::LISTEN_ALL_NSID), "{socket:?}");
        assert_eq!((socket.rx_ring, socket.tx_ring), (None, None));
    }
    // A→B: one of them stops capping, and only that one reads back so.
    plain.socket().set_cap_ack(false)?;
    let again = diag.query_netlink_sockets().await?;
    let capped = |port: u32| {
        again
            .iter()
            .find(|s| s.protocol_name() == "route" && s.portid == port)
            .and_then(|s| s.flags)
            .map(|flags| flags.contains(NetlinkSocketFlags::CAP_ACK))
    };
    assert_eq!(
        (capped(plain.socket().pid()), capped(subscribed.socket().pid())),
        (Some(false), Some(true))
    );
    // The memory counters, when asked for: every socket has a receive
    // buffer.
    let with_memory = diag.query(&SocketFilter::netlink().show_meminfo().build()).await?;
    assert!(
        !with_memory.is_empty()
            && with_memory.iter().all(|s| {
                matches!(s, SocketInfo::Netlink(s) if s.mem_info.as_ref().is_some_and(|m| m.rcvbuf > Some(0)))
            }),
        "{with_memory:?}"
    );
    // Not asked for, not sent.
    let without = SocketFilter {
        kind: FilterKind::Netlink(NetlinkFilter { show_flags: false, ..Default::default() }),
    };
    let unflagged = diag.query(&without).await?;
    assert!(
        !unflagged.is_empty()
            && unflagged.iter().all(|s| matches!(s, SocketInfo::Netlink(s) if s.flags.is_none())),
        "{unflagged:?}"
    );

    // Through the untyped query a netlink socket has no uid: its port id
    // is not one.
    let filter = nlink::sockdiag::SocketFilter::netlink().build();
    let untyped = diag.query(&filter).await?;
    assert_eq!(
        untyped.len(),
        sockets.len(),
        "the untyped query lists the same sockets"
    );
    assert!(
        untyped.iter().all(|s| s.uid().is_none()),
        "a netlink socket reports no uid"
    );
    Ok(())
}

/// A TCP client connected to `127.0.0.1:port` with `TCP_FASTOPEN_CONNECT`
/// set. With no cookie for the server, which a new namespace never has,
/// the kernel records why fast open did not happen and connects as usual.
#[cfg(feature = "sockdiag")]
fn fastopen_client(port: u16) -> std::net::TcpStream {
    use std::os::fd::FromRawFd;

    let one: libc::c_int = 1;
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: socket calls on an fd this function owns, with pointers to
    // locals of the size each call is told; the fd is handed to the
    // TcpStream, which closes it.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        let rc = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN_CONNECT,
            (&raw const one).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        assert_eq!(
            rc,
            0,
            "TCP_FASTOPEN_CONNECT: {}",
            std::io::Error::last_os_error()
        );
        let rc = libc::connect(
            fd,
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        assert_eq!(rc, 0, "connect: {}", std::io::Error::last_os_error());
        std::net::TcpStream::from_raw_fd(fd)
    }
}

/// #974: a socket's window scales and its app-limited flag are the ones
/// `ss -ti` prints. `tcp_info` packs them in two bytes of bitfields:
/// `tcpi_snd_wscale : 4, tcpi_rcv_wscale : 4`, then
/// `tcpi_delivery_rate_app_limited : 1, tcpi_fastopen_client_fail : 2`.
/// `snd_wscale()` and `rcv_wscale()` were each other's nibble, and the
/// flag was "the byte is not 0", so a client whose fast open had failed
/// was always app-limited.
///
/// The listener's receive buffer is small and locked, so the server
/// offers window scale 0 where the client offers its default: the two
/// differ. And the server never reads, so the client's send stalls on the
/// peer's window with data still queued, which is not app-limited.
#[cfg(feature = "sockdiag")]
#[tokio::test]
async fn tcp_info_reads_its_window_scales_and_app_limited_flag_as_ss_does() -> nlink::Result<()> {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    use nlink::netlink::SockDiag;
    use nlink::sockdiag::SocketFilter;

    use crate::common::traffic::{in_ns, lo_up};

    require_root!();
    let ns = TestNamespace::new("rg-tcpinfo")?;
    lo_up(&ns).await?;

    let (listener, mut client) = in_ns(&ns, || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let small: libc::c_int = 16384;
        // SAFETY: a setsockopt on the listener's own fd, with a pointer to
        // a local of the size it is told.
        let rc = unsafe {
            libc::setsockopt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const small).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_RCVBUF: {}", std::io::Error::last_os_error());
        let port = listener
            .local_addr()
            .expect("the listener's address")
            .port();
        (listener, fastopen_client(port))
    });
    let port = listener
        .local_addr()
        .expect("the listener's address")
        .port();
    let (_server, _) = listener.accept().expect("accept");
    client.set_nonblocking(true).expect("nonblocking");

    let diag: Connection<SockDiag> = Connection::new_in(ns.name())?;
    let filter = SocketFilter::tcp()
        .connected()
        .remote_port(port)
        .with_tcp_info()
        .build();
    let dport = format!("= :{port}");

    // Fill the peer's window and the send buffer, until the kernel has a
    // delivery-rate sample from a moment the application was not the
    // limit. `ss` says when.
    let chunk = [0u8; 65536];
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let (ss, info) = loop {
        while client.write(&chunk).is_ok() {}
        tokio::time::sleep(Duration::from_millis(50)).await;
        let ss = ns.exec("ss", &["-tin", "dport", &dport])?;
        // Read after `ss`: a flag that changed in between shows next round.
        let got = diag.query(&filter).await?;
        let info = got
            .iter()
            .filter_map(|s| s.as_inet())
            .find_map(|s| s.tcp_info.clone())
            .expect("the client socket's tcp_info");
        if !ss.contains("app_limited") && ss.contains("wscale:") {
            break (ss, info);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the stalled send never read as not app-limited: {ss}"
        );
    };

    let shown = ss
        .split_whitespace()
        .find_map(|w| w.strip_prefix("wscale:"))
        .expect("ss prints the window scales");
    let (snd, rcv) = shown.split_once(',').expect("wscale:<snd>,<rcv>");
    assert_ne!(
        snd, rcv,
        "the two scales differ, or the test cannot tell them apart: {ss}"
    );
    assert_eq!(
        (info.snd_wscale().to_string(), info.rcv_wscale().to_string()),
        (snd.to_string(), rcv.to_string()),
        "snd_wscale and rcv_wscale are what ss prints as wscale:{shown}"
    );
    assert!(
        !info.delivery_rate_app_limited,
        "ss does not call the socket app-limited, and neither does tcp_info: {ss}"
    );
    // The two bits next to that flag: the client asked for fast open and
    // had no cookie. `ss` does not print it; the kernel's own TCP_INFO does.
    assert_eq!(
        info.fastopen_client_fail,
        nlink::sockdiag::TcpFastopenClientFail::CookieUnavailable,
        "{info:?}"
    );
    let mut raw = [0u8; 104];
    let mut len = raw.len() as libc::socklen_t;
    // SAFETY: getsockopt into a buffer of the length it is told.
    let rc = unsafe {
        libc::getsockopt(
            client.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            raw.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    assert_eq!(rc, 0, "TCP_INFO: {}", std::io::Error::last_os_error());
    assert_eq!(
        (info.wscale, info.options),
        (raw[6], raw[5]),
        "sock_diag and getsockopt(TCP_INFO) report the same bytes"
    );
    if cfg!(target_endian = "little") {
        assert_eq!(
            raw[7], 0x02,
            "not app-limited (bit 0), no cookie (1 in bits 1-2)"
        );
    }
    Ok(())
}

/// #974: a FIB lookup connection opens in a namespace, like every other
/// protocol's, and answers from that namespace's tables.
/// `Connection::<FibLookup>::new_in` did not compile: the protocol type
/// had no `Default`.
///
/// And what a lookup with a mark answers: `NETLINK_FIB_LOOKUP` looks in
/// the one table the request names (main, for none) and never consults
/// the rules, so a mark that a rule sends to another table changes
/// nothing. `ip route get … mark` is what a marked packet would do.
#[tokio::test]
async fn a_fib_lookup_opens_in_a_namespace_and_reads_one_table() -> nlink::Result<()> {
    use nlink::netlink::FibLookup;
    use nlink::netlink::fib_lookup::{FibResultNl, RouteType};

    require_root!();
    let ns = TestNamespace::new("rg-fib")?;
    let empty = TestNamespace::new("rg-fib-empty")?;
    for args in [
        "link add d0 type dummy",
        "link set d0 up",
        "addr add 10.9.0.1/24 dev d0",
        "route add 10.20.0.0/16 via 10.9.0.2",
        "route add 10.20.30.0/24 via 10.9.0.3 table 100",
        "rule add fwmark 0x100 lookup 100",
    ] {
        ns.exec("ip", &args.split(' ').collect::<Vec<_>>())?;
    }
    let addr = Ipv4Addr::new(10, 20, 30, 40);

    let fib: Connection<FibLookup> = Connection::new_in(ns.name())?;
    let main = fib.lookup(addr).await?;
    assert!(main.is_success(), "{main:?}");
    assert_eq!(
        (main.table_id, main.prefix_len, main.route_type),
        (254, 16, RouteType::Unicast),
        "the main table's /16: {main:?}"
    );
    let other = fib.lookup_in_table(addr, 100).await?;
    assert_eq!(
        (other.table_id, other.prefix_len),
        (100, 24),
        "table 100's /24: {other:?}"
    );
    let custom = fib
        .lookup_with_options(FibResultNl::for_addr_in_table(addr, 100))
        .await?;
    assert_eq!(
        (custom.table_id, custom.prefix_len),
        (100, 24),
        "{custom:?}"
    );

    // The same question in a namespace with no routes has no answer.
    let nowhere: Connection<FibLookup> = Connection::new_in(empty.name())?;
    let none = nowhere.lookup(addr).await?;
    assert!(
        !none.is_success(),
        "an empty namespace has no route: {none:?}"
    );

    // A marked packet takes table 100, by the rule…
    let marked = ns.exec("ip", &["route", "get", "10.20.30.40", "mark", "0x100"])?;
    assert!(
        marked.contains("via 10.9.0.3"),
        "the rule sends mark 0x100 to table 100: {marked}"
    );
    // …and the lookup still answers from main: the kernel does not walk
    // the rules for it.
    #[allow(deprecated)]
    let with_mark = fib.lookup_with_mark(addr, 0x100).await?;
    assert_eq!(
        (with_mark.table_id, with_mark.prefix_len),
        (main.table_id, main.prefix_len),
        "a mark does not change which table a FIB lookup reads: {with_mark:?}"
    );
    Ok(())
}

/// #974: a device that reports no MDI-X status reads as `Unknown`, as
/// `ethtool` prints it. `ETH_TP_MDI_INVALID` is 0, `ETH_TP_MDI` 1,
/// `ETH_TP_MDI_X` 2 and `ETH_TP_MDI_AUTO` 3; nlink read 0 as MDI, 1 as
/// MDI-X and 2 as auto, so a veth, which reports 0, was "MDI".
#[tokio::test]
async fn a_veths_mdix_status_is_unknown_as_ethtool_prints_it() -> nlink::Result<()> {
    use nlink::netlink::Ethtool;
    use nlink::netlink::genl::ethtool::MdiX;
    use nlink::netlink::link::VethLink;

    require_root!();
    nlink::require_modules!("veth");
    let ns = TestNamespace::new("rg-mdix")?;
    ns.connection()?
        .add_link(VethLink::new("ve0", "ve1"))
        .await?;
    let ethtool: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;

    let info = ethtool.get_link_info("ve0").await?;

    let shown = ns.exec("ethtool", &["ve0"])?;
    assert!(
        shown.contains("MDI-X: Unknown"),
        "ethtool reports no MDI-X status for a veth: {shown}"
    );
    assert_eq!(
        (info.tp_mdix, info.tp_mdix_ctrl),
        (Some(MdiX::Unknown), Some(MdiX::Unknown)),
        "ETH_TP_MDI_INVALID is no status and no control"
    );
    Ok(())
}

/// The link modes a device advertises, as the legacy ioctl reports them
/// (`ETHTOOL_GLINKSETTINGS`): the first 64 bits of the bitmap. Call it
/// inside the device's namespace.
///
/// Netlink cannot be the oracle here: `LINKMODES_GET` reports the
/// advertised bits masked by the supported ones, and a tap supports none.
fn advertised_by_ioctl(ifname: &str) -> u64 {
    const SIOCETHTOOL: libc::c_ulong = 0x8946;
    const ETHTOOL_GLINKSETTINGS: u32 = 0x4c;
    // struct ethtool_link_settings is 48 bytes, 12 words, then three
    // bitmaps of `link_mode_masks_nwords` words each. That count is the
    // last byte of the fourth word.
    const HEADER_WORDS: usize = 12;
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        data: *mut u32,
        pad: [u8; 16],
    }
    let mut name = [0u8; 16];
    name[..ifname.len()].copy_from_slice(ifname.as_bytes());

    // SAFETY: an ioctl on a socket this function owns, with a request
    // that points at a buffer of the size the kernel is told.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        let ask = |buf: &mut Vec<u32>| {
            let mut req = IfReq {
                name,
                data: buf.as_mut_ptr(),
                pad: [0; 16],
            };
            let rc = libc::ioctl(fd, SIOCETHTOOL, &raw mut req);
            assert_eq!(
                rc,
                0,
                "ETHTOOL_GLINKSETTINGS: {}",
                std::io::Error::last_os_error()
            );
        };
        // Asked with no words, the kernel answers with minus the count.
        let mut probe = vec![0u32; HEADER_WORDS];
        probe[0] = ETHTOOL_GLINKSETTINGS;
        ask(&mut probe);
        let words = -(probe[3].to_ne_bytes()[3] as i8);
        assert!(words >= 2, "the kernel has {words} words of link modes");
        let words = words as usize;

        let mut buf = vec![0u32; HEADER_WORDS + 3 * words];
        buf[0] = ETHTOOL_GLINKSETTINGS;
        buf[3] = u32::from_ne_bytes([0, 0, 0, words as u8]);
        ask(&mut buf);
        libc::close(fd);
        // supported, then advertising, then the peer's.
        let advertising = &buf[HEADER_WORDS + words..];
        u64::from(advertising[0]) | u64::from(advertising[1]) << 32
    }
}

/// #974: the link modes `advertise` names become the advertised set, as
/// `ethtool -s dev advertise <mask>` makes them. Two things were wrong:
///
/// - the entries of the bitset were numbered 1, 2, 3…, and the kernel
///   takes one type only there (`ETHTOOL_A_BITSET_BITS_BIT`): a second
///   mode was `EINVAL`, "only ETHTOOL_A_BITSET_BITS_BIT allowed";
/// - the bitset had no `ETHTOOL_A_BITSET_NOMASK`, so the kernel changed
///   the bits it listed and kept the rest: a mode once advertised stayed.
///
/// A tap is the one device here whose driver takes link settings. It
/// needs `/dev/net/tun`, which a rootless container may not have, so the
/// test asks for host root: the CI lane skips it, on record.
#[tokio::test]
async fn advertised_link_modes_become_the_advertised_set() -> nlink::Result<()> {
    use nlink::netlink::Ethtool;

    use crate::common::traffic::in_ns;

    require_root!();
    nlink::require_host_root!();
    nlink::require_modules!("tun");
    let ns = TestNamespace::new("rg-advertise")?;
    ns.exec("ip", &["tuntap", "add", "dev", "tap0", "mode", "tap"])?;
    let ethtool: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;
    let advertised = || in_ns(&ns, || advertised_by_ioctl("tap0"));
    // ETHTOOL_LINK_MODE_10baseT_Full_BIT, 100baseT_Full, 1000baseT_Full.
    let (m10, m100, m1000) = (1u64 << 1, 1u64 << 3, 1u64 << 5);
    assert_eq!(advertised(), 0, "a new tap advertises nothing");

    let two = ethtool
        .set_link_modes("tap0", |m| {
            m.advertise_modes(&["1000baseT/Full", "100baseT/Full"])
        })
        .await;
    assert!(
        two.is_ok() && advertised() == m1000 | m100,
        "two modes are advertised (got {}, and {:#x})",
        said(&two),
        advertised()
    );

    ethtool
        .set_link_modes("tap0", |m| m.advertise("10baseT/Full"))
        .await?;
    assert_eq!(
        advertised(),
        m10,
        "the modes named are the advertised set: the two from before are gone"
    );

    let err = ethtool
        .set_link_modes("tap0", |m| m.advertise("11baseT/Full"))
        .await
        .expect_err("a mode the kernel does not know");
    assert!(err.to_string().contains("bit name not found"), "{err}");
    assert_eq!(advertised(), m10, "and nothing changed");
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
/// kernel's lookup includes the mark, and neither call could send it, so
/// such an SA could only be flushed.
#[tokio::test]
async fn an_sa_with_a_mark_can_be_fetched_and_deleted() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("xfrm_user", "esp4");
    let ns = TestNamespace::new("rg-xfrmmark")?;
    let xfrm: Connection<Xfrm> = Connection::new_in(ns.name())?;
    let marked = sa(0x200).mark(5, 0xffff_ffff);
    xfrm.add_sa(sa(0x100)).await?;
    xfrm.add_sa(marked.clone()).await?;
    xfrm.add_sa(sa(0x300).mark(0x10, 0xf0)).await?;
    assert!(
        has_sa(&ns, 0x100) && has_sa(&ns, 0x200) && has_sa(&ns, 0x300),
        "the three SAs are installed"
    );

    // The key the builder gives carries the mark.
    let fetched = xfrm.get_sa(marked.key()).await?;
    assert!(
        fetched
            .as_ref()
            .and_then(|sa| sa.mark)
            .is_some_and(|m| (m.v, m.m) == (5, 0xffff_ffff)),
        "get_sa finds the SA that carries a mark (got {fetched:?})"
    );
    // A key without it names an unmarked SA, and there is none at this SPI.
    let bare = XfrmSaKey::new(SRC, DST, 0x200, IpsecProtocol::Esp);
    assert!(
        xfrm.get_sa(bare).await?.is_none(),
        "no unmarked SA has SPI 0x200"
    );
    assert!(
        !xfrm.del_sa_if_exists(bare).await?,
        "and so none is deleted"
    );
    assert!(has_sa(&ns, 0x200), "the marked SA is still installed");

    let deleted = xfrm.del_sa(bare.mark(5, 0xffff_ffff)).await;
    assert!(
        deleted.is_ok() && !has_sa(&ns, 0x200),
        "del_sa removes the SA that carries a mark (got {})",
        said(&deleted)
    );

    // An SA a dump returned is deleted by the key it gives, mask included.
    let dumped = xfrm.get_security_associations().await?;
    let third = dumped
        .iter()
        .find(|sa| sa.spi == 0x300)
        .expect("the SA at SPI 0x300 is listed");
    let key = third.key().expect("an IPv4 SA has a key");
    assert_eq!(
        key,
        sa(0x300).mark(0x10, 0xf0).key(),
        "the dumped SA's key is the builder's"
    );
    assert!(
        xfrm.del_sa_if_exists(key).await?,
        "the SA at SPI 0x300 is deleted by its dumped key"
    );
    assert!(
        has_sa(&ns, 0x100) && !has_sa(&ns, 0x300),
        "the unmarked SA is not what either delete named: {}",
        ns.exec("ip", &["xfrm", "state"])?
    );
    Ok(())
}

/// The policies `ip xfrm policy` lists, one block of text each.
fn policies(ns: &TestNamespace) -> Vec<String> {
    let listed = ns.exec("ip", &["xfrm", "policy"]).expect("ip xfrm policy");
    let mut blocks: Vec<String> = Vec::new();
    for line in listed.lines() {
        match blocks.last_mut() {
            Some(block) if line.starts_with(char::is_whitespace) => {
                block.push('\n');
                block.push_str(line);
            }
            _ => blocks.push(line.to_string()),
        }
    }
    blocks
}

/// Whether `ip xfrm policy` lists a policy whose text has every one of
/// `words`.
fn has_policy(ns: &TestNamespace, words: &[&str]) -> bool {
    policies(ns)
        .iter()
        .any(|p| words.iter().all(|w| p.contains(w)))
}

/// A policy for every IPv4 packet in `dir`, with one ESP tunnel template.
fn policy(dir: PolicyDirection) -> XfrmSpBuilder {
    let sel = XfrmSelector {
        family: libc::AF_INET as u16,
        ..Default::default()
    };
    XfrmSpBuilder::new(sel, dir)
        .priority(100)
        .template(XfrmUserTmpl::match_any(
            SRC,
            DST,
            IpsecProtocol::Esp,
            XfrmMode::Tunnel,
            1,
        ))
}

/// #970: a policy installed with an `if_id` can be fetched and deleted.
/// The kernel compares the interface id, and neither call could send it:
/// `del_sp_if_exists` answered `Ok(false)` with the policy still there.
#[tokio::test]
async fn a_policy_with_an_if_id_can_be_fetched_and_deleted() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("xfrm_user", "esp4");
    let ns = TestNamespace::new("rg-xfrmifid")?;
    let xfrm: Connection<Xfrm> = Connection::new_in(ns.name())?;
    let outbound = policy(PolicyDirection::Out).if_id(7);
    xfrm.add_sp(policy(PolicyDirection::In)).await?;
    xfrm.add_sp(outbound.clone()).await?;
    assert!(
        has_policy(&ns, &["dir in "]) && has_policy(&ns, &["dir out ", "if_id 0x7"]),
        "both policies are installed"
    );

    let fetched = xfrm.get_sp(outbound.key()).await?;
    assert!(
        fetched
            .as_ref()
            .is_some_and(|p| p.if_id == Some(7) && p.direction == PolicyDirection::Out),
        "get_sp finds the policy that carries an if_id (got {fetched:?})"
    );
    // A key without the interface id names another policy, which is not
    // there.
    let sel = XfrmSelector {
        family: libc::AF_INET as u16,
        ..Default::default()
    };
    let bare = XfrmPolicyKey::new(sel, PolicyDirection::Out);
    assert!(
        xfrm.get_sp(bare).await?.is_none(),
        "no outbound policy is without an if_id"
    );
    assert!(
        !xfrm.del_sp_if_exists(bare).await?,
        "and so none is deleted"
    );
    assert!(
        has_policy(&ns, &["dir out "]),
        "the outbound policy is still installed"
    );

    let deleted = xfrm.del_sp_if_exists(bare.if_id(7)).await;
    assert!(
        has_policy(&ns, &["dir in "]),
        "the inbound policy is not what the delete named"
    );
    assert!(
        matches!(deleted, Ok(true)) && !has_policy(&ns, &["dir out "]),
        "del_sp_if_exists removes the policy that carries an if_id (got {deleted:?}, still listed: {})",
        has_policy(&ns, &["dir out "])
    );
    Ok(())
}

/// #970: a policy is deleted by the key a dump gives it, which is its
/// index with its mark and its type. `del_sp` could not delete by index,
/// nor name a mark, nor reach the sub-policy database.
#[tokio::test]
async fn a_dumped_policy_is_deleted_by_its_index_mark_and_type() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("xfrm_user", "esp4");
    let ns = TestNamespace::new("rg-xfrmidx")?;
    let xfrm: Connection<Xfrm> = Connection::new_in(ns.name())?;
    xfrm.add_sp(policy(PolicyDirection::In)).await?;
    xfrm.add_sp(policy(PolicyDirection::Forward).mark(3, 0xff))
        .await?;
    // The same selector and direction as the first, in the sub-policy
    // database: only the type tells them apart. nlink has no builder for
    // one, so `ip` installs it.
    #[rustfmt::skip]
    ns.exec("ip", &[
        "xfrm", "policy", "add", "dir", "in", "priority", "100", "ptype", "sub",
        "tmpl", "src", "10.0.0.1", "dst", "10.0.0.2", "proto", "esp", "mode", "tunnel", "reqid", "1",
    ])?;
    assert!(
        has_policy(&ns, &["dir in ", "ptype main"])
            && has_policy(&ns, &["dir in ", "ptype sub"])
            && has_policy(&ns, &["dir fwd ", "mark 0x3/0xff"]),
        "the three policies are installed: {:?}",
        policies(&ns)
    );

    let dumped = xfrm.get_security_policies().await?;
    let forward = dumped
        .iter()
        .find(|p| p.direction == PolicyDirection::Forward)
        .expect("the forward policy is listed");
    let sub = dumped
        .iter()
        .find(|p| p.policy_type == XfrmPolicyType::Sub)
        .expect("the sub policy is listed with its type");
    assert_ne!(forward.index, 0, "a dumped policy has an index");

    // By index alone the marked policy is not found: the kernel compares
    // the mark there too.
    let by_index = XfrmPolicyKey::by_index(forward.index, PolicyDirection::Forward);
    assert!(
        xfrm.get_sp(by_index).await?.is_none(),
        "an index without the mark finds nothing"
    );
    let found = xfrm.get_sp(forward.key()).await?;
    assert!(
        found.is_some_and(
            |p| p.index == forward.index && p.mark.is_some_and(|m| (m.v, m.m) == (3, 0xff))
        ),
        "the dumped key finds the marked policy"
    );
    xfrm.del_sp(forward.key()).await?;
    assert!(
        !has_policy(&ns, &["dir fwd "]),
        "the marked policy is deleted by its dumped key"
    );

    xfrm.del_sp(sub.key()).await?;
    assert!(
        !has_policy(&ns, &["ptype sub"]) && has_policy(&ns, &["dir in ", "ptype main"]),
        "the sub policy is deleted and the main one with its selector is not: {:?}",
        policies(&ns)
    );
    assert_eq!(
        policies(&ns).len(),
        1,
        "one policy is left: {:?}",
        policies(&ns)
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
    assert!(
        added.is_ok() && states.contains("encap type espinudp sport 4500 dport 54321"),
        "an SA with NAT-T towards port 54321 installs as espinudp (got {})",
        said(&added)
    );
    assert!(
        states.contains("encap type espinudp sport 4500 dport 4500"),
        "and the one towards port 4500 is unchanged: {states}"
    );
    // nlink reads the ports back as it sent them.
    let key = sa(0x300).key();
    let encap = xfrm
        .get_sa(key)
        .await?
        .and_then(|sa| sa.encap)
        .expect("the SA has an encap");
    assert_eq!(
        (
            u16::from_be(encap.encap_sport),
            u16::from_be(encap.encap_dport)
        ),
        (4500, 54321)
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

/// A confirmed ICMPv6 echo entry, `fd00::1` to `fd00::2`, with this id.
fn icmp6_entry(id: u16) -> ConntrackBuilder {
    let (a, b): (Ipv6Addr, Ipv6Addr) = (
        "fd00::1".parse().expect("an address"),
        "fd00::2".parse().expect("an address"),
    );
    ConntrackBuilder::new_v6(IpProtocol::Icmpv6)
        .orig(ConntrackTuple::v6(a, b).icmp(128, 0, id))
        .status(ConntrackStatus::CONFIRMED)
        .timeout(Duration::from_secs(120))
}

/// #972: an ICMPv6 conntrack entry installs with its type, code and id,
/// reads back with them, and is deleted by them. The tuple was written
/// with the ICMPv4 attribute ids, which the kernel refuses for ICMPv6, and
/// the parser read only those, so an ICMPv6 entry the kernel reported had
/// no type, code or id for a delete to name.
#[tokio::test]
async fn an_icmpv6_conntrack_entry_installs_with_its_type_code_and_id() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_conntrack", "nf_conntrack_netlink");
    let ns = TestNamespace::new("rg-cticmp6")?;
    let nf: Connection<Netfilter> = Connection::new_in(ns.name())?;
    nf.add_conntrack(udp6_entry()).await?;

    let added = nf.add_conntrack(icmp6_entry(7)).await;

    let listed = conntrack_list(&ns, "ipv6");
    assert!(
        listed.contains("sport=1000 dport=2000"),
        "the IPv6 UDP entry is listed: {listed}"
    );
    assert!(
        added.is_ok() && listed.contains("type=128 code=0 id=7"),
        "an ICMPv6 echo entry installs and conntrack lists its type, code and id (got {})",
        said(&added)
    );

    // A second echo between the same addresses, which must survive the
    // delete of the first: only the id tells them apart.
    nf.add_conntrack(icmp6_entry(8)).await?;
    let entries = nf.get_conntrack_v6().await?;
    let echo = |id: u16| {
        entries.iter().find(|e| {
            e.proto == IpProtocol::Icmpv6
                && (e.orig.icmp_type, e.orig.icmp_code, e.orig.icmp_id)
                    == (Some(128), Some(0), Some(id))
        })
    };
    let first = echo(7)
        .unwrap_or_else(|| panic!("the entry reads back with its type, code and id: {entries:?}"));
    assert!(echo(8).is_some(), "and so does the second: {entries:?}");

    nf.del_conntrack_entry(first).await?;
    let listed = conntrack_list(&ns, "ipv6");
    assert!(
        !listed.contains("id=7"),
        "the first echo entry is deleted: {listed}"
    );
    assert!(
        listed.contains("id=8") && listed.contains("sport=1000 dport=2000"),
        "the second echo entry and the UDP entry are not what the delete named: {listed}"
    );
    Ok(())
}

/// Found with #972: an ICMP entry added with no reply tuple gets the reply
/// the kernel itself would track. An echo request is answered by an echo
/// reply, another type, so the reply tuple of a `type=8` entry is
/// `type=0`, and of a `type=128` ICMPv6 one `type=129`. The mirrored
/// tuple kept the request's type, which no reply packet has, so the entry
/// never saw its replies.
#[tokio::test]
async fn a_mirrored_icmp_reply_tuple_has_the_replys_type() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("nf_conntrack", "nf_conntrack_netlink");
    let ns = TestNamespace::new("rg-cticmpreply")?;
    let nf: Connection<Netfilter> = Connection::new_in(ns.name())?;
    nf.add_conntrack(icmp6_entry(7)).await?;
    nf.add_conntrack(
        ConntrackBuilder::new_v4(IpProtocol::Icmp)
            .orig(
                ConntrackTuple::v4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2))
                    .icmp(8, 0, 9),
            )
            .status(ConntrackStatus::CONFIRMED)
            .timeout(Duration::from_secs(120)),
    )
    .await?;

    // What the kernel tracks for a real ping, as `conntrack -L` prints it:
    // the original direction, then the reply.
    let v6 = conntrack_list(&ns, "ipv6");
    assert!(
        v6.contains("src=fd00::1 dst=fd00::2 type=128 code=0 id=7")
            && v6.contains("src=fd00::2 dst=fd00::1 type=129 code=0 id=7"),
        "an ICMPv6 echo's reply tuple is an echo reply: {v6}"
    );
    let v4 = conntrack_list(&ns, "ipv4");
    assert!(
        v4.contains("src=10.0.0.1 dst=10.0.0.2 type=8 code=0 id=9")
            && v4.contains("src=10.0.0.2 dst=10.0.0.1 type=0 code=0 id=9"),
        "an ICMP echo's reply tuple is an echo reply: {v4}"
    );

    // And it reads back so, which is what a delete by entry sends.
    let entries = nf.get_conntrack_v6().await?;
    let echo = entries
        .iter()
        .find(|e| e.proto == IpProtocol::Icmpv6)
        .expect("the ICMPv6 entry");
    assert_eq!(
        (echo.orig.icmp_type, echo.reply.icmp_type),
        (Some(128), Some(129))
    );
    nf.del_conntrack_entry(echo).await?;
    assert!(
        !conntrack_list(&ns, "ipv6").contains("id=7"),
        "the entry is deleted"
    );
    assert!(
        conntrack_list(&ns, "ipv4").contains("id=9"),
        "the IPv4 one is not"
    );
    Ok(())
}

/// #973: a TCP entry in `SYN_SENT2` installs in that state and reads back
/// in it. The enum numbered it 10; the kernel's `TCP_CONNTRACK_SYN_SENT2`
/// is 9, which read back as `Listen`.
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
    assert!(
        added.is_ok() && listed.contains("SYN_SENT2"),
        "an entry created in SynSent2 is listed as SYN_SENT2 (got {})",
        said(&added)
    );

    // Each reads back in the state it was created in.
    let entries = nf.get_conntrack().await?;
    let state_of = |sport: u16| {
        entries
            .iter()
            .find(|e| e.orig.src_port == Some(sport))
            .and_then(|e| e.tcp_state)
    };
    assert_eq!(state_of(5001), Some(TcpConntrackState::Established));
    assert_eq!(state_of(5002), Some(TcpConntrackState::SynSent2));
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
    assert!(
        all.len() == 2 && all.iter().any(|e| e.proto == IpProtocol::Udp),
        "get_conntrack lists the IPv4 and the IPv6 entry (it lists {})",
        all.len()
    );

    // One family is still there to ask for.
    let v4 = nf.get_conntrack_v4().await?;
    assert_eq!(v4.len(), 1, "{v4:?}");
    assert_eq!(v4[0].proto, IpProtocol::Tcp);
    Ok(())
}
