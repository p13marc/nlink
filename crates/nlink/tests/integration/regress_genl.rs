//! Regression tests for the Generic Netlink findings of the 2026-12-12
//! pre-release review (#1019).
//!
//! Each test states what should hold. The bugs are fixed, so the
//! assertions that were `known_bug!` markers are plain ones.

use std::time::Duration;

use nlink::netlink::genl::ethtool::EthtoolEvent;
use nlink::netlink::{Connection, Ethtool, Mptcp};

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
    let bind = socket2_bind(&listener, SocketAddrV4::new(pair.b_addr, 0));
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
    socket2_connect(&stream, SocketAddrV4::new(pair.b_addr, port));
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

/// bind(2) and listen(2) on a socket made elsewhere; the address it got.
fn socket2_bind(listener: &std::net::TcpListener, addr: std::net::SocketAddrV4) -> std::net::SocketAddrV4 {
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
fn socket2_connect(stream: &std::net::TcpStream, addr: std::net::SocketAddrV4) {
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
