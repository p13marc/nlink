//! Async I/O on a TUN device (#999): packets read and written through
//! `AsyncTunTap` in a namespace.

use std::{
    net::{Ipv4Addr, UdpSocket},
    pin::Pin,
    time::Duration,
};

use nlink::netlink::addr::Ipv4Address;
use nlink::tuntap::{AsyncTunTap, Mode, TunTap};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::common::TestNamespace;
use crate::common::traffic::in_ns;

const WITHIN: Duration = Duration::from_secs(5);
/// The namespace's address on the tun, and the peer the test plays.
const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 98, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 98, 0, 2);

/// Whether `packet` is the UDP datagram `payload` from `LOCAL` to `PEER`.
fn is_ours(packet: &[u8], payload: &[u8]) -> bool {
    packet.len() >= 28
        && packet[0] == 0x45
        && packet[9] == 17
        && packet[12..16] == LOCAL.octets()
        && packet[16..20] == PEER.octets()
        && packet[28..] == *payload
}

/// The answer to a UDP datagram: addresses and ports swapped. Both
/// checksums are sums over those fields, so they still hold.
fn answer(packet: &[u8]) -> Vec<u8> {
    let mut out = packet.to_vec();
    let (src, dst) = (packet[12..16].to_vec(), packet[16..20].to_vec());
    out[12..16].copy_from_slice(&dst);
    out[16..20].copy_from_slice(&src);
    let (sport, dport) = (packet[20..22].to_vec(), packet[22..24].to_vec());
    out[20..22].copy_from_slice(&dport);
    out[22..24].copy_from_slice(&sport);
    out
}

/// #999: a TUN device made asynchronous carries packets both ways. A UDP
/// datagram the namespace sends to the peer's address comes out of
/// `recv`; its answer, written with `send`, reaches the socket that sent
/// it. The same again through `AsyncRead` and `AsyncWrite`. And a `recv`
/// with nothing to read waits: the descriptor is non-blocking and the
/// runtime wakes it, which is the whole of the feature.
///
/// It needs `/dev/net/tun`, which a rootless container may not have, so
/// the test asks for host root: the CI lane skips it, on record.
#[tokio::test]
async fn an_async_tun_carries_packets_both_ways() -> nlink::Result<()> {
    require_root!();
    nlink::require_host_root!();
    nlink::require_modules!("tun");

    let ns = TestNamespace::new("tun-async")?;
    let tun = in_ns(&ns, || {
        TunTap::builder().name("tun0").mode(Mode::Tun).no_pi(true).create()
    })
    .expect("create tun0 in the namespace");
    let conn = ns.connection()?;
    conn.add_address(Ipv4Address::new("tun0", LOCAL, 24)).await?;
    conn.set_link_up("tun0").await?;

    let mut tun: AsyncTunTap = tun.into_async().expect("register the tun with the runtime");
    assert_eq!((tun.name(), tun.mode(), tun.is_persistent()), ("tun0", Mode::Tun, false));

    // A socket in the namespace, on the tun's address.
    let socket = in_ns(&ns, || UdpSocket::bind((LOCAL, 0))).expect("bind in the namespace");
    socket.set_read_timeout(Some(WITHIN)).expect("a read timeout");
    let mut buf = [0u8; 2048];

    // Whatever the link sent when it came up (IPv6 router solicitations)
    // is read off; then nothing is left, and a recv waits instead of
    // returning EAGAIN or blocking the thread.
    let idle = async {
        loop {
            tun.recv(&mut buf).await.expect("recv");
        }
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(300), idle).await.is_err(),
        "a recv on an idle tun waits"
    );

    // Out of the namespace: the datagram is the next IPv4 packet read.
    socket.send_to(b"out through recv", (PEER, 9)).expect("send to the peer");
    let packet = tokio::time::timeout(WITHIN, async {
        loop {
            let len = tun.recv(&mut buf).await.expect("recv");
            if is_ours(&buf[..len], b"out through recv") {
                return buf[..len].to_vec();
            }
        }
    })
    .await
    .expect("the datagram sent to the peer comes out of the tun");

    // Into the namespace: the answer reaches the socket.
    let reply = answer(&packet);
    assert_eq!(tun.send(&reply).await.expect("send"), reply.len());
    let (len, from) = socket.recv_from(&mut buf).expect("the answer written to the tun arrives");
    assert_eq!((&buf[..len], from), (&b"out through recv"[..], (PEER, 9).into()));

    // The same through the traits.
    socket.send_to(b"out through poll_read", (PEER, 9)).expect("send to the peer");
    let packet = tokio::time::timeout(WITHIN, async {
        loop {
            let mut storage = [0u8; 2048];
            let mut read = ReadBuf::new(&mut storage);
            std::future::poll_fn(|cx| Pin::new(&mut tun).poll_read(cx, &mut read))
                .await
                .expect("poll_read");
            if is_ours(read.filled(), b"out through poll_read") {
                return read.filled().to_vec();
            }
        }
    })
    .await
    .expect("the datagram comes out of poll_read");
    let reply = answer(&packet);
    let wrote = std::future::poll_fn(|cx| Pin::new(&mut tun).poll_write(cx, &reply))
        .await
        .expect("poll_write");
    assert_eq!(wrote, reply.len());
    std::future::poll_fn(|cx| Pin::new(&mut tun).poll_flush(cx)).await.expect("poll_flush");
    let (len, from) = socket.recv_from(&mut buf).expect("the answer written with poll_write arrives");
    assert_eq!((&buf[..len], from), (&b"out through poll_read"[..], (PEER, 9).into()));

    // And back to the blocking device, which reads the next datagram
    // with a plain read.
    let mut tun = tun.into_blocking().expect("back to blocking");
    assert_eq!(tun.name(), "tun0");
    socket.send_to(b"out through read_packet", (PEER, 9)).expect("send to the peer");
    let packet = tokio::task::spawn_blocking(move || {
        loop {
            let mut buf = [0u8; 2048];
            let len = tun.read_packet(&mut buf).expect("read_packet");
            if is_ours(&buf[..len], b"out through read_packet") {
                return len;
            }
        }
    });
    let len = tokio::time::timeout(WITHIN, packet)
        .await
        .expect("a blocking read returns the datagram")
        .expect("no panic");
    assert_eq!(len, 28 + b"out through read_packet".len());
    Ok(())
}
