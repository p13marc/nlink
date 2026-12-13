//! Regression tests for the Generic Netlink findings of the 2026-12-12
//! pre-release review (#1019).
//!
//! Each test states what should hold. The bugs are fixed, so the
//! assertions that were `known_bug!` markers are plain ones.

use std::time::Duration;

use nlink::netlink::genl::ethtool::EthtoolEvent;
use nlink::netlink::{Connection, Devlink, Ethtool, Mptcp};

use crate::common::TestNamespace;
use crate::common::known_bug::said;

/// #975: an MPTCP `remove` for a token that does not exist fails on the
/// token. The request was built from the event attribute ids, so the kernel
/// found neither a token nor an id in it and refused it as incomplete.
#[tokio::test]
async fn an_mptcp_remove_for_an_unknown_token_fails_on_the_token() -> nlink::Result<()> {
    require_root!();
    let ns = TestNamespace::new("rg-mptcp")?;
    let mptcp: Connection<Mptcp> = Connection::new_in_async(ns.name()).await?;

    let removed = mptcp.del_addr(0xdead_beef, 1).await;

    let message = said(&removed);
    assert!(removed.is_err(), "no connection has that token");
    assert!(
        !message.contains("missing required inputs"),
        "the kernel reads the token and the address id in the request (it answered: {message})"
    );
    Ok(())
}

/// `ip mptcp monitor` in a namespace: the events the kernel sends there,
/// one line each, read through something other than nlink.
struct MptcpMonitor {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl MptcpMonitor {
    fn start(ns: &TestNamespace) -> nlink::Result<Self> {
        use std::io::BufRead;
        let mut cmd = std::process::Command::new("ip");
        cmd.args(["mptcp", "monitor"]).stdout(std::process::Stdio::piped());
        let mut child = ns.spawn(cmd)?;
        let out = child.stdout.take().expect("the monitor's stdout is piped");
        let (tx, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        // Its socket joins the event group before the first event matters.
        std::thread::sleep(Duration::from_millis(300));
        Ok(Self {
            child,
            lines,
            seen: Vec::new(),
        })
    }

    /// The first line that has every one of `words`, within 5 s.
    fn expect(&mut self, what: &str, words: &[&str]) -> String {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let found = words.iter().all(|w| line.contains(w));
                    self.seen.push(line.clone());
                    if found {
                        return line;
                    }
                }
                Err(_) => panic!("{what}: no monitor line with {words:?} within 5 s; it printed {:#?}", self.seen),
            }
        }
    }
}

impl Drop for MptcpMonitor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An MPTCP socket (`IPPROTO_MPTCP`) made inside `ns`.
fn mptcp_socket(ns: &TestNamespace) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    crate::common::traffic::in_ns(ns, || {
        // SAFETY: a plain socket(2); the fd is owned from here on.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP) };
        assert!(fd >= 0, "socket(IPPROTO_MPTCP): {}", std::io::Error::last_os_error());
        unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
    })
}

/// A connection's token, from `MPTCP_INFO` (`mptcpi_token`, at offset 12).
fn mptcp_token(stream: &std::net::TcpStream) -> u32 {
    use std::os::fd::AsRawFd;
    const SOL_MPTCP: libc::c_int = 284;
    const MPTCP_INFO: libc::c_int = 1;
    let mut info = [0u8; 256];
    let mut len = info.len() as libc::socklen_t;
    // SAFETY: the buffer is `len` bytes long and the kernel writes at most that.
    let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), SOL_MPTCP, MPTCP_INFO, info.as_mut_ptr().cast(), &mut len) };
    assert_eq!(rc, 0, "getsockopt(MPTCP_INFO): {}", std::io::Error::last_os_error());
    u32::from_ne_bytes(info[12..16].try_into().unwrap())
}

/// #975, against a live connection: a userspace path manager announces an
/// address, takes the announcement back, opens a second subflow and closes
/// it, and `ip mptcp monitor` on each side sees every step. Each of the
/// four requests was refused as "missing required inputs".
#[tokio::test]
async fn a_userspace_path_manager_announces_removes_and_opens_and_closes_a_subflow() -> nlink::Result<()> {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};

    use nlink::netlink::addr::Ipv4Address;
    use nlink::netlink::genl::mptcp::{MptcpAddress, MptcpAnnounceBuilder, MptcpSubflowBuilder};

    require_root!();
    nlink::require_modules!("veth");
    let pair = crate::common::topo::NsPair::new("rg-mptcpsf", 175).await?;
    // The client's connections are managed from user space; the server's
    // by the kernel, which takes two more subflows by default.
    let userspace = crate::common::traffic::in_ns(&pair.a, || nlink::netlink::sysctl::set("net.mptcp.pm_type", "1"));
    if let Err(e) = userspace {
        eprintln!("Skipping test: sysctl 'net.mptcp.pm_type' not writable ({e})");
        return Ok(());
    }
    let second = Ipv4Addr::new(10, 175, 0, 3);
    pair.a
        .connection()?
        .add_address(Ipv4Address::with_index(pair.a_ifindex, second, 24))
        .await?;

    let mut here = MptcpMonitor::start(&pair.a)?;
    let mut there = MptcpMonitor::start(&pair.b)?;

    // A connection, with data both ways so that it is fully established.
    let listener = TcpListener::from(mptcp_socket(&pair.b));
    let bind = bind_and_listen(&listener, SocketAddrV4::new(pair.b_addr, 0));
    let port = bind.port();
    // The listener stays open: a join for a port nothing listens on is reset.
    let accepting = std::thread::spawn(move || -> std::io::Result<(TcpListener, TcpStream)> {
        let (mut peer, _) = listener.accept()?;
        let mut byte = [0u8; 1];
        peer.read_exact(&mut byte)?;
        peer.write_all(b"y")?;
        Ok((listener, peer))
    });
    let mut stream = TcpStream::from(mptcp_socket(&pair.a));
    connect_to(&stream, SocketAddrV4::new(pair.b_addr, port));
    stream.write_all(b"x")?;
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte)?;
    let _server = accepting.join().expect("the server thread ran")?;
    let token = mptcp_token(&stream);
    let token_text = format!("token={token:08x}");
    here.expect("the connection is established", &["ESTABLISHED", &token_text]);

    let mptcp: Connection<Mptcp> = Connection::new_in_async(pair.a.name()).await?;

    // Announce the second address, as id 3; the peer hears it.
    mptcp
        .announce_addr(MptcpAnnounceBuilder::new(token).addr_id(3).address(IpAddr::V4(second)))
        .await?;
    there.expect("the peer hears the announcement", &["ANNOUNCED", "remid=3", &format!("daddr4={second}")]);

    // Take it back.
    mptcp.del_addr(token, 3).await?;
    there.expect("the peer hears the removal", &["REMOVED", "remid=3"]);

    // A second subflow, from the second address to the server's port.
    let remote = MptcpAddress::with_port(IpAddr::V4(pair.b_addr), port);
    mptcp
        .create_subflow(
            MptcpSubflowBuilder::new(token)
                .local_addr(IpAddr::V4(second))
                .local_id(2)
                .remote_addr(remote.clone()),
        )
        .await?;
    let opened = here.expect(
        "the subflow is established",
        &["SF_ESTABLISHED", &token_text, "locid=2", &format!("saddr4={second}")],
    );
    there.expect("the peer has the subflow too", &["SF_ESTABLISHED", &format!("saddr4={}", pair.b_addr)]);
    let sport: u16 = opened
        .split_whitespace()
        .find_map(|w| w.strip_prefix("sport="))
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("the monitor line names the source port: {opened}"));

    // Close it, by its addresses and ports.
    mptcp
        .destroy_subflow(
            MptcpSubflowBuilder::new(token)
                .local_addr(MptcpAddress::with_port(IpAddr::V4(second), sport))
                .remote_addr(remote),
        )
        .await?;
    here.expect("the subflow is closed", &["SF_CLOSED", &token_text, &format!("sport={sport}")]);

    // And the connection still carries data over the first subflow.
    stream.write_all(b"z")?;
    Ok(())
}

/// #1011: the same story as typed events, on both ends and in order:
/// created, established, announced, removed, subflow established and
/// closed, closed. Each is checked against the line `ip mptcp monitor`
/// printed for it. There was no way to read the group: a path manager
/// could send the four commands and never learn the token they take.
#[tokio::test]
async fn mptcp_events_arrive_typed_and_in_order() -> nlink::Result<()> {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};

    use nlink::netlink::addr::Ipv4Address;
    use nlink::netlink::genl::mptcp::{MptcpAddress, MptcpAnnounceBuilder, MptcpEvent, MptcpSubflowBuilder};

    use crate::common::events::expect_event;

    require_root!();
    nlink::require_modules!("veth");
    let pair = crate::common::topo::NsPair::new("rg-mptcpev", 176).await?;
    let userspace = crate::common::traffic::in_ns(&pair.a, || nlink::netlink::sysctl::set("net.mptcp.pm_type", "1"));
    if let Err(e) = userspace {
        eprintln!("Skipping test: sysctl 'net.mptcp.pm_type' not writable ({e})");
        return Ok(());
    }
    let second = Ipv4Addr::new(10, 176, 0, 3);
    pair.a
        .connection()?
        .add_address(Ipv4Address::with_index(pair.a_ifindex, second, 24))
        .await?;

    // Listeners first: nlink's on each end, and ip's next to them.
    let watch_here: Connection<Mptcp> = Connection::new_in_async(pair.a.name()).await?;
    watch_here.subscribe()?;
    let mut here = watch_here.events().await;
    let watch_there: Connection<Mptcp> = Connection::new_in_async(pair.b.name()).await?;
    watch_there.subscribe()?;
    let mut there = watch_there.events().await;
    let mut ip_here = MptcpMonitor::start(&pair.a)?;
    let mut ip_there = MptcpMonitor::start(&pair.b)?;
    let within = Duration::from_secs(5);
    // A word of a monitor line, as `key=value`.
    let word = |line: &str, key: &str| -> String {
        line.split_whitespace()
            .find_map(|w| w.strip_prefix(key).and_then(|w| w.strip_prefix('=')))
            .unwrap_or_else(|| panic!("the monitor line has {key}=: {line}"))
            .to_string()
    };

    let listener = TcpListener::from(mptcp_socket(&pair.b));
    let port = bind_and_listen(&listener, SocketAddrV4::new(pair.b_addr, 0)).port();
    let accepting = std::thread::spawn(move || -> std::io::Result<(TcpListener, TcpStream)> {
        let (mut peer, _) = listener.accept()?;
        let mut byte = [0u8; 1];
        peer.read_exact(&mut byte)?;
        peer.write_all(b"y")?;
        Ok((listener, peer))
    });
    let mut stream = TcpStream::from(mptcp_socket(&pair.a));
    connect_to(&stream, SocketAddrV4::new(pair.b_addr, port));
    stream.write_all(b"x")?;
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte)?;
    let server = accepting.join().expect("the server thread ran")?;
    let token = mptcp_token(&stream);
    let local = stream.local_addr()?;
    let remote = SocketAddr::from((pair.b_addr, port));

    // The client's end: created, then established, with the token the
    // socket itself reports and the addresses it has. Nothing comes
    // between: the next event is the one expected.
    let created = expect_event(&mut here, within, "the connection is created", |_: &MptcpEvent| true).await?;
    let MptcpEvent::Created(info) = &created else {
        panic!("the first event is Created: {created:?}");
    };
    assert_eq!((info.token, info.local, info.remote), (token, local, remote));
    assert_eq!(info.server_side, Some(false));
    let established = expect_event(&mut here, within, "the connection is established", |_: &MptcpEvent| true).await?;
    let MptcpEvent::Established(info) = &established else {
        panic!("the second event is Established: {established:?}");
    };
    assert_eq!((info.token, info.local, info.remote), (token, local, remote));
    // The monitor prints the event's name right-aligned in brackets, so
    // ` CLOSED]` is the connection's close and not a subflow's.
    let line = ip_here.expect("ip sees it created", &[" CREATED]", &format!("token={token:08x}")]);
    assert_eq!(
        (word(&line, "saddr4"), word(&line, "sport"), word(&line, "dport")),
        (local.ip().to_string(), local.port().to_string(), port.to_string()),
        "{line}"
    );
    ip_here.expect("ip sees it established", &[" ESTABLISHED]", &format!("token={token:08x}")]);

    // The server's end: its listener first, then a connection with its
    // own token that says it was accepted.
    let listening = expect_event(&mut there, within, "the server listens", |_: &MptcpEvent| true).await?;
    // Not checked against the monitor: CI's iproute2 (6.1) predates the
    // listener events, which came with Linux 6.2.
    assert_eq!(listening, MptcpEvent::ListenerCreated { addr: remote });
    let created = expect_event(&mut there, within, "the server's connection is created", |_: &MptcpEvent| true).await?;
    let MptcpEvent::Created(info) = &created else {
        panic!("the server's second event is Created: {created:?}");
    };
    assert_eq!((info.local, info.remote, info.server_side), (remote, local, Some(true)));
    let their_token = info.token;
    assert_eq!(their_token, mptcp_token(&server.1), "the token the accepted socket reports");
    let established = expect_event(&mut there, within, "the server's connection is established", |_: &MptcpEvent| true).await?;
    assert!(
        matches!(&established, MptcpEvent::Established(info) if info.token == their_token),
        "{established:?}"
    );

    let mptcp: Connection<Mptcp> = Connection::new_in_async(pair.a.name()).await?;

    // Announce the second address as id 3: the peer hears it, and hears
    // it taken back.
    mptcp
        .announce_addr(MptcpAnnounceBuilder::new(token).addr_id(3).address(IpAddr::V4(second)))
        .await?;
    let announced = expect_event(&mut there, within, "the announcement", |_: &MptcpEvent| true).await?;
    let MptcpEvent::Announced { token: of, rem_id, addr, port: announced_port } = &announced else {
        panic!("the server's fourth event is Announced: {announced:?}");
    };
    assert_eq!((*of, *rem_id, *addr), (their_token, 3, IpAddr::V4(second)));
    let line = ip_there.expect("ip sees the announcement", &["ANNOUNCED", "remid=3"]);
    assert_eq!(announced_port.map(|p| p.to_string()), Some(word(&line, "dport")), "{line}");
    mptcp.del_addr(token, 3).await?;
    let removed = expect_event(&mut there, within, "the removal", |_: &MptcpEvent| true).await?;
    assert_eq!(removed, MptcpEvent::Removed { token: their_token, rem_id: 3 });
    ip_there.expect("ip sees the removal", &["REMOVED", "remid=3"]);

    // A second subflow, from the second address: established on both
    // ends, each from its own side.
    let target = MptcpAddress::with_port(IpAddr::V4(pair.b_addr), port);
    mptcp
        .create_subflow(
            MptcpSubflowBuilder::new(token)
                .local_addr(IpAddr::V4(second))
                .local_id(2)
                .remote_addr(target.clone()),
        )
        .await?;
    let opened = expect_event(&mut here, within, "the subflow is established", |_: &MptcpEvent| true).await?;
    let MptcpEvent::SubflowEstablished(subflow) = &opened else {
        panic!("the client's third event is SubflowEstablished: {opened:?}");
    };
    assert_eq!((subflow.token, subflow.local.ip(), subflow.remote), (token, IpAddr::V4(second), remote));
    assert_eq!((subflow.loc_id, subflow.backup, subflow.error), (2, false, None));
    let line = ip_here.expect("ip sees the subflow", &["SF_ESTABLISHED", &format!("token={token:08x}")]);
    assert_eq!(
        (word(&line, "saddr4"), word(&line, "sport"), word(&line, "locid")),
        (second.to_string(), subflow.local.port().to_string(), "2".to_string()),
        "{line}"
    );
    let subflow_local = subflow.local;
    let joined = expect_event(&mut there, within, "the server has the subflow", |_: &MptcpEvent| true).await?;
    assert!(
        matches!(&joined, MptcpEvent::SubflowEstablished(s)
            if s.token == their_token && s.local == remote && s.remote == subflow_local),
        "{joined:?}"
    );

    // Close it: closed on both ends.
    mptcp
        .destroy_subflow(
            MptcpSubflowBuilder::new(token)
                .local_addr(MptcpAddress::with_port(IpAddr::V4(second), subflow_local.port()))
                .remote_addr(target),
        )
        .await?;
    let closed = expect_event(&mut here, within, "the subflow is closed", |_: &MptcpEvent| true).await?;
    assert!(
        matches!(&closed, MptcpEvent::SubflowClosed(s) if s.token == token && s.local == subflow_local && s.remote == remote),
        "{closed:?}"
    );
    ip_here.expect("ip sees the subflow closed", &["SF_CLOSED]", &format!("sport={}", subflow_local.port())]);
    let closed = expect_event(&mut there, within, "the server's subflow is closed", |_: &MptcpEvent| true).await?;
    assert!(
        matches!(&closed, MptcpEvent::SubflowClosed(s) if s.token == their_token && s.remote == subflow_local),
        "{closed:?}"
    );

    // The connection goes: each end's last event is its Closed. The
    // first subflow's own close may come before it.
    drop(stream);
    drop(server);
    let is_closed = |of: u32| move |e: &MptcpEvent| *e == MptcpEvent::Closed { token: of };
    expect_event(&mut here, within, "the client's connection is closed", is_closed(token)).await?;
    let listener_closed = MptcpEvent::ListenerClosed { addr: remote };
    let last = expect_event(&mut there, within, "the server's connection or listener is closed", |e: &MptcpEvent| {
        *e == (MptcpEvent::Closed { token: their_token }) || *e == listener_closed
    })
    .await?;
    let other = expect_event(&mut there, within, "the other of the two", |e: &MptcpEvent| {
        *e != last && (*e == (MptcpEvent::Closed { token: their_token }) || *e == listener_closed)
    })
    .await?;
    assert_ne!(last, other);
    ip_here.expect("ip sees it closed", &[" CLOSED]", &format!("token={token:08x}")]);
    Ok(())
}

/// bind(2) and listen(2) on a socket made elsewhere; the address it got.
fn bind_and_listen(listener: &std::net::TcpListener, addr: std::net::SocketAddrV4) -> std::net::SocketAddrV4 {
    use std::os::fd::AsRawFd;
    let sin = sockaddr_in(addr);
    // SAFETY: `sin` is a sockaddr_in of the length given.
    let rc = unsafe {
        libc::bind(listener.as_raw_fd(), std::ptr::from_ref(&sin).cast(), size_of::<libc::sockaddr_in>() as libc::socklen_t)
    };
    assert_eq!(rc, 0, "bind: {}", std::io::Error::last_os_error());
    // SAFETY: a plain listen(2).
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 8) }, 0, "listen: {}", std::io::Error::last_os_error());
    match listener.local_addr().expect("a bound socket has an address") {
        std::net::SocketAddr::V4(v4) => v4,
        other => panic!("an IPv4 listener, not {other}"),
    }
}

/// connect(2) on a socket made elsewhere.
fn connect_to(stream: &std::net::TcpStream, addr: std::net::SocketAddrV4) {
    use std::os::fd::AsRawFd;
    let sin = sockaddr_in(addr);
    // SAFETY: `sin` is a sockaddr_in of the length given.
    let rc = unsafe {
        libc::connect(stream.as_raw_fd(), std::ptr::from_ref(&sin).cast(), size_of::<libc::sockaddr_in>() as libc::socklen_t)
    };
    assert_eq!(rc, 0, "connect: {}", std::io::Error::last_os_error());
}

fn sockaddr_in(addr: std::net::SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*addr.ip()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// #976: a change arrives as the event of its kind, with what changed in it.
/// Notifications were matched against the `*_GET` command ids, and the
/// kernel sends `*_NTF` ones, so every one arrived as `Unknown`; and a
/// features event, had one come, carried the device's name and no bits.
#[tokio::test]
async fn ethtool_changes_arrive_as_the_events_of_their_kind() -> nlink::Result<()> {
    use crate::common::events::expect_event;
    require_root!();
    nlink::require_modules!("veth");
    let ns = TestNamespace::new("rg-ethntf")?;
    // Four queues each way, so that there are channels to take away.
    ns.exec(
        "ip",
        &[
            "link", "add", "ve0", "numtxqueues", "4", "numrxqueues", "4", "type", "veth", "peer", "name", "ve1",
            "numtxqueues", "4", "numrxqueues", "4",
        ],
    )?;
    let ethtool: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;
    let watcher: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;
    watcher.subscribe()?;
    let mut events = watcher.events().await;
    let within = Duration::from_secs(5);
    let feature = "tx-tcp-segmentation";
    let before = ethtool.get_features("ve0").await?;
    assert!(before.active.is_set(feature), "a new veth has {feature} on");
    // A notification's bit sets are compact: bits by index, no names.
    let bit = |name: &str| before.active.index(name).unwrap_or_else(|| panic!("ve0 has a {name} bit"));
    let (tso, csum) = (bit(feature), bit("tx-checksum-ip-generic"));

    ethtool.set_features("ve0", |f| f.disable(feature)).await?;
    let event = expect_event(&mut events, within, "a features change on ve0", |e| {
        !matches!(e, EthtoolEvent::Unknown { .. })
    })
    .await?;
    let EthtoolEvent::FeaturesChanged { ifname, features } = &event else {
        panic!("the notification is a FeaturesChanged event (it is {event:?})");
    };
    assert_eq!(ifname.as_deref(), Some("ve0"));
    assert!(
        !features.active.is_set_by_index(tso) && features.active.is_set_by_index(csum),
        "the event carries the features as they are now: bit {tso} off and bit {csum} on in {:?}",
        features.active
    );

    ethtool.set_channels("ve0", |c| c.rx(2).tx(2)).await?;
    let event = expect_event(&mut events, within, "a channels change on ve0", |e| {
        !matches!(e, EthtoolEvent::Unknown { .. })
    })
    .await?;
    let EthtoolEvent::ChannelsChanged { ifname, channels } = &event else {
        panic!("the notification is a ChannelsChanged event (it is {event:?})");
    };
    assert_eq!(ifname.as_deref(), Some("ve0"));
    assert_eq!((channels.rx_count, channels.tx_count), (Some(2), Some(2)), "{channels:?}");
    // What `ethtool` itself reads now.
    let by_ethtool = ns.exec("ethtool", &["-l", "ve0"])?;
    assert!(by_ethtool.contains("RX:\t\t2") && by_ethtool.contains("TX:\t\t2"), "{by_ethtool}");
    Ok(())
}

/// #1012: an ethtool request for an interface named by index sends the
/// index (`ETHTOOL_A_HEADER_DEV_INDEX`). It was turned into a name with an
/// `RTM_GETLINK` first: a request more, and a rename in between read
/// another device or none.
#[tokio::test]
async fn an_ethtool_request_by_index_sends_the_index() -> nlink::Result<()> {
    use nlink::netlink::AttrIter;
    use nlink::netlink::link::DummyLink;
    use nlink::replay::{Frame, Recorder};

    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-ethidx")?;
    let route = ns.connection()?;
    route.add_link(DummyLink::new("ei0")).await?;
    let index = route.get_link_by_name("ei0").await?.expect("ei0 exists").ifindex();

    let recorder = Recorder::new();
    let ethtool: Connection<Ethtool> = recorder.connection_async_in(ns.netns()).await?;
    let features = ethtool.get_features(index).await?;
    assert_eq!(features.ifname.as_deref(), Some("ei0"));
    // The request's header (attribute 1, after the netlink and generic
    // netlink headers) holds the index and nothing else.
    let fixture = recorder.fixture();
    let sent = fixture
        .frames()
        .iter()
        .filter_map(|f| match f {
            Frame::Sent(bytes) => Some(bytes),
            _ => None,
        })
        .next_back()
        .expect("a request was sent");
    let (_, header) = AttrIter::new(&sent[20..])
        .find(|(kind, _)| kind & 0x3FFF == 1)
        .expect("the request has a header");
    let named: Vec<(u16, Vec<u8>)> = AttrIter::new(header).map(|(k, v)| (k, v.to_vec())).collect();
    assert_eq!(named, vec![(1, index.to_ne_bytes().to_vec())], "DEV_INDEX alone, no DEV_NAME");

    // Renamed between two calls, the device is still the one asked for.
    route.set_link_name_by_index(index, "ei1").await?;
    assert_eq!(ethtool.get_features(index).await?.ifname.as_deref(), Some("ei1"));
    // An index with no device: the kernel's ENODEV, which still reads as
    // not found.
    let missing = ethtool.get_features(index + 1000).await.expect_err("no such device");
    assert!(missing.is_no_device() && missing.is_not_found(), "{missing}");
    Ok(())
}

/// #1012: trap groups and policers, listed and looked up, in a namespace
/// with no devlink device (no host or CI kernel here has netdevsim). A
/// dump is empty; a lookup on a device the kernel does not know is the
/// kernel's error for it, not an empty answer. The lookup is the
/// single-object request (review of #1057), whose attribute policy the
/// kernel applies before it looks for the device: `ENODEV` also says the
/// group name and policer id went out as attributes the kernel accepts.
#[tokio::test]
async fn devlink_trap_groups_and_policers_read_where_there_is_no_device() -> nlink::Result<()> {
    nlink::require_root!();
    let ns = TestNamespace::new("dl-traps")?;
    let devlink: Connection<Devlink> = Connection::new_in_async(ns.name()).await?;
    assert!(devlink.get_trap_groups().await?.is_empty(), "no device, no trap group");
    assert!(devlink.get_trap_policers().await?.is_empty(), "no device, no policer");
    // ENODEV, as `devlink trap group show netdevsim/netdevsim1` answers.
    let group = devlink.get_trap_group("netdevsim", "netdevsim1", "l2_drops").await;
    assert!(group.as_ref().is_err_and(|e| e.is_no_device()), "{group:?}");
    let policer = devlink.get_trap_policer("netdevsim", "netdevsim1", 1).await;
    assert!(policer.as_ref().is_err_and(|e| e.is_no_device()), "{policer:?}");
    Ok(())
}

/// #1012: MAC merge and cable tests on a device that has neither. veth has
/// no `get_mm`/`set_mm` and no PHY, so each request is the kernel's
/// `EOPNOTSUPP`, by index and by name. That alone would also be the answer
/// to a request with the wrong attribute ids, so the kernel's checks that
/// run before it asks the device are made to refuse a value each: the
/// policy names the attribute's range, and the TDR config is read.
#[tokio::test]
async fn ethtool_mac_merge_and_cable_tests_are_refused_where_unsupported() -> nlink::Result<()> {
    use nlink::netlink::genl::ethtool::CablePair;
    require_root!();
    nlink::require_modules!("veth");
    let ns = TestNamespace::new("rg-ethmm")?;
    ns.exec("ip", &["link", "add", "ve0", "type", "veth", "peer", "name", "ve1"])?;
    let ethtool: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;
    let index = ns.connection()?.get_link_by_name("ve0").await?.expect("ve0 exists").ifindex();
    let unsupported = |what: &str, r: nlink::Result<()>| {
        assert!(r.as_ref().is_err_and(|e| e.is_not_supported()), "{what}: {r:?}");
    };
    unsupported("get_mm", ethtool.get_mm(index).await.map(drop));
    unsupported("get_mm_by_name", ethtool.get_mm_by_name("ve0").await.map(drop));
    unsupported("set_mm", ethtool.set_mm(index, |m| m.tx_enabled(true).verify_time(10)).await);
    unsupported(
        "set_mm_by_name",
        ethtool
            .set_mm_by_name("ve0", |m| m.pmac_enabled(false).verify_enabled(true).tx_min_frag_size(124))
            .await,
    );
    unsupported("cable_test", ethtool.cable_test(index).await);
    unsupported("cable_test_tdr", ethtool.cable_test_tdr("ve0", |t| t).await);
    unsupported(
        "cable_test_tdr with a config",
        ethtool.cable_test_tdr(index, |t| t.first_cm(100).last_cm(500).step_cm(100).pair(CablePair::B)).await,
    );

    // ERANGE from the policy, which names the attribute's range.
    let refused = |what: &str, r: nlink::Result<()>, errno: i32, says: &str| {
        let e = r.expect_err(what);
        assert_eq!(e.errno(), Some(errno), "{what}: {e:?}");
        assert!(e.ext_ack().is_some_and(|m| m.contains(says)), "{what}: {e:?}");
    };
    refused("verify_time 0", ethtool.set_mm(index, |m| m.verify_time(0)).await, 34, "1..=128");
    refused("tx_min_frag_size 59", ethtool.set_mm(index, |m| m.tx_min_frag_size(59)).await, 34, "60..=252");
    refused(
        "first after last",
        ethtool.cable_test_tdr(index, |t| t.first_cm(500).last_cm(100)).await,
        22,
        "first/last",
    );
    Ok(())
}
