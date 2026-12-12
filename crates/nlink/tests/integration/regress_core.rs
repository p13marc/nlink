//! Regression tests for the connection-level findings of the 2026-12-12
//! pre-release review (#1019): dumps, batches and the tc(8) unit parsers.
//!
//! Each test states what should hold; the assertion a known bug breaks is a
//! `known_bug!` naming its issue.

use std::net::Ipv4Addr;
use std::time::Duration;

use nlink::netlink::route::Ipv4Route;
use serde_json::Value;
use tokio_stream::StreamExt;

use crate::common::TestNamespace;
use crate::common::converge::ip_json;
use crate::common::known_bug::said;

/// Add `count` dummy links, `dm0` up, in one `ip -batch`: enough links that
/// a link dump does not fit one read.
fn many_links(ns: &TestNamespace, count: u32) -> nlink::Result<()> {
    let script = format!(
        "i=0; while [ $i -lt {count} ]; do echo \"link add dm$i type dummy\"; i=$((i+1)); done | ip -batch -"
    );
    ns.exec("sh", &["-c", &script])?;
    ns.exec("ip", &["link", "set", "dm0", "up"])?;
    Ok(())
}

/// #937: a dump on a connection whose last dump stream was dropped early
/// succeeds. The kernel keeps a dump running until it is read to the end,
/// and refuses another on that socket until then. Both ways a connection
/// reads its socket, and a stream after the stream as well as an eager
/// dump.
#[tokio::test]
async fn a_dump_after_a_stream_dropped_early_succeeds() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-dumpdrop")?;
    many_links(&ns, 300)?;
    for (mode, conn) in [
        ("mutex", ns.connection()?),
        ("dispatcher", ns.connection()?.with_dispatcher()),
    ] {
        {
            let mut links = conn.stream_links().await?;
            let first = links.next().await;
            assert!(matches!(first, Some(Ok(_))), "{mode}: the stream yields a link");
        }
        let next = conn.get_links().await;
        assert!(
            next.as_ref().is_ok_and(|links| links.len() >= 300),
            "{mode}: the dump after a dropped stream lists every link (got {})",
            said(&next)
        );

        // And a stream after a stream that was dropped.
        {
            let mut links = conn.stream_links().await?;
            let _ = links.next().await;
        }
        let mut links = conn.stream_links().await?;
        let mut listed = 0;
        while let Some(link) = links.next().await {
            link.map_err(|e| e.with_context(format!("{mode}: the second stream")))?;
            listed += 1;
        }
        assert!(listed >= 300, "{mode}: the second stream lists every link ({listed})");
    }
    Ok(())
}

/// #937: `DumpStream::cancel` reads the dump out there and then, so what
/// follows on the connection finds nothing in its way.
#[tokio::test]
async fn a_cancelled_stream_leaves_the_connection_free() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-dumpcancel")?;
    many_links(&ns, 300)?;
    for (mode, conn) in [
        ("mutex", ns.connection()?),
        ("dispatcher", ns.connection()?.with_dispatcher()),
    ] {
        let mut links = conn.stream_links().await?;
        let first = links.next().await;
        assert!(matches!(first, Some(Ok(_))), "{mode}: the stream yields a link");
        links.cancel().await;

        // Not a dump: a request that would not have read the old one out.
        conn.set_link_up("dm1").await?;
        let next = conn.get_links().await;
        assert!(
            next.as_ref().is_ok_and(|links| links.len() >= 300),
            "{mode}: the dump after a cancelled stream lists every link (got {})",
            said(&next)
        );
    }
    Ok(())
}

/// #937: an eager dump whose future is dropped before it has read its
/// answer leaves the kernel's dump running, and the next dump reads it
/// out. The future is dropped after one, two and three polls: one of them
/// is after the request went out and before its answer was read.
#[tokio::test]
async fn a_dump_after_an_eager_dump_was_dropped_succeeds() -> nlink::Result<()> {
    use std::future::Future;
    use std::task::Poll;
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-dumpeager")?;
    many_links(&ns, 300)?;
    for (mode, conn) in [
        ("mutex", ns.connection()?),
        ("dispatcher", ns.connection()?.with_dispatcher()),
    ] {
        for polls in 1..=3 {
            {
                let mut dump = Box::pin(conn.get_links());
                for _ in 0..polls {
                    let polled =
                        std::future::poll_fn(|cx| Poll::Ready(dump.as_mut().poll(cx).is_ready())).await;
                    if polled {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
            let next = conn.get_links().await;
            assert!(
                next.as_ref().is_ok_and(|links| links.len() >= 300),
                "{mode}: the dump after one dropped at poll {polls} lists every link (got {})",
                said(&next)
            );
        }
    }
    Ok(())
}

/// #938: a dump issued while a dump stream is alive on its connection
/// answers, with an error if it must. It waited for the stream's lock, and
/// that wait was outside the operation timeout.
#[tokio::test]
async fn a_dump_issued_while_a_stream_is_alive_answers() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-dumplock")?;
    many_links(&ns, 300)?;
    // A short operation timeout: failing by it is an answer too.
    let conn = ns.connection()?.timeout(Duration::from_secs(1));
    let mut links = conn.stream_links().await?;
    let first = links.next().await;
    assert!(matches!(first, Some(Ok(_))), "the stream yields a link");

    let answer = tokio::time::timeout(Duration::from_secs(4), conn.get_addresses()).await;

    assert!(
        answer.is_ok(),
        "a second dump answers while a stream is alive, instead of waiting past its own 1 s timeout"
    );
    // And the answer names the stream, not a kernel that went quiet.
    let error = answer.expect("answered").expect_err("the stream holds the connection");
    assert!(error.is_dump_stream_active() && !error.is_timeout(), "{error}");
    assert_eq!(error.kind(), nlink::ErrorKind::DumpStreamActive);
    // A request that is not a dump waits for the same lock.
    let up = tokio::time::timeout(Duration::from_secs(4), conn.set_link_up("dm1")).await;
    assert!(
        up.is_ok_and(|up| up.is_err_and(|e| e.is_dump_stream_active())),
        "a request answers too"
    );

    // The stream is not hurt by it, and the connection is free after it.
    let mut listed = 1;
    while let Some(link) = links.next().await {
        link?;
        listed += 1;
    }
    assert!(listed >= 300, "the stream lists every link ({listed})");
    assert!(!conn.get_addresses().await?.is_empty(), "lo has an address");
    // The ended stream no longer holds the connection, so it must not read
    // the socket either: polled again, beside a dump of the same type, it
    // stays ended and takes none of that dump's links.
    let (again, all) = tokio::join!(links.next(), conn.get_links());
    assert!(again.is_none(), "a stream polled after its end stays ended");
    assert!(all?.len() >= 300, "the dump beside it gets every link");
    assert!(links.next().await.is_none());

    // With a dispatcher a dump still waits for the stream (the kernel runs
    // one per socket), and answers the same way; a request does not wait.
    let conn = ns.connection()?.with_dispatcher().timeout(Duration::from_secs(1));
    let mut links = conn.stream_links().await?;
    let _ = links.next().await;
    let answer = tokio::time::timeout(Duration::from_secs(4), conn.get_addresses()).await;
    assert!(
        answer.is_ok_and(|answer| answer.is_err_and(|e| e.is_dump_stream_active())),
        "dispatcher: a second dump answers while a stream is alive"
    );
    conn.set_link_up("dm2").await?;
    drop(links);
    Ok(())
}

/// The routes of `ns` whose destination starts with `prefix`.
fn routes_under(ns: &TestNamespace, prefix: &str) -> usize {
    let routes = ip_json(ns, &["route", "show"]).expect("ip route show");
    let routes: &[Value] = routes.as_array().map_or(&[], Vec::as_slice);
    routes
        .iter()
        .filter(|r| r["dst"].as_str().is_some_and(|dst| dst.starts_with(prefix)))
        .count()
}

/// #939: a batched route keeps its device. `Batch::add_route` encoded the
/// route with no resolved interfaces, so `RTA_OIF` was never written.
#[tokio::test]
async fn a_batched_device_route_is_installed() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-batchdev")?;
    many_links(&ns, 1)?;
    let conn = ns.connection()?;
    let dm0 = conn
        .get_link_by_name("dm0")
        .await?
        .expect("dm0 exists")
        .ifindex();

    let mut batch = conn.batch();
    for i in 0..10u8 {
        batch = batch.add_route(Ipv4Route::new(Ipv4Addr::new(10, 100, 0, i), 32).dev_index(dm0));
    }
    let results = batch.execute().await?;

    assert_eq!(results.len(), 10, "one result per operation");
    let installed = routes_under(&ns, "10.100.0.");
    assert!(
        results.all_ok() && installed == 10,
        "ten batched device routes are installed ({} succeeded, ip lists {installed}; first error: {:?})",
        results.success_count(),
        results.errors().next().map(|(_, e)| e.to_string())
    );

    // A delete names the device too, and a device given by name is that
    // operation's error: a batch resolves no name.
    let results = conn
        .batch()
        .del_route(Ipv4Route::new(Ipv4Addr::new(10, 100, 0, 0), 32).dev_index(dm0))
        .add_route(Ipv4Route::new(Ipv4Addr::new(10, 100, 1, 0), 32).dev("dm0"))
        .del_route(Ipv4Route::new(Ipv4Addr::new(10, 100, 0, 1), 32).dev("dm0"))
        .add_route(Ipv4Route::new(Ipv4Addr::new(10, 100, 1, 1), 32).dev_index(dm0))
        .execute()
        .await?;
    assert_eq!(results.len(), 4, "one result per operation");
    let failed: Vec<(usize, String)> = results.errors().map(|(i, e)| (i, e.to_string())).collect();
    assert_eq!(failed.len(), 2, "{failed:?}");
    assert!(
        failed.iter().all(|(i, e)| [1, 2].contains(i) && e.contains("dev_index()")),
        "the two operations with a device name say what to use: {failed:?}"
    );
    assert_eq!(routes_under(&ns, "10.100.0."), 9, "one route was deleted");
    assert_eq!(routes_under(&ns, "10.100.1."), 1, "one route was added");
    Ok(())
}

/// #940: a batch of a thousand operations returns a thousand results. A
/// chunk was capped by its bytes alone, and the kernel queues one reply per
/// operation before the first is read, so the receive buffer overflowed.
#[tokio::test]
async fn a_batch_of_a_thousand_operations_returns_every_result() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-batchbig")?;
    many_links(&ns, 1)?;
    let conn = ns.connection()?;
    let dm0 = conn
        .get_link_by_name("dm0")
        .await?
        .expect("dm0 exists")
        .ifindex();

    let mut batch = conn.batch();
    for i in 0..1000u32 {
        batch = batch.add_route(Ipv4Route::new(Ipv4Addr::from(0x0a65_0000 + i), 32).dev_index(dm0));
    }
    let executed = tokio::time::timeout(Duration::from_secs(60), batch.execute())
        .await
        .expect("the batch answers within a minute");

    assert!(
        executed.as_ref().is_ok_and(|results| results.len() == 1000 && results.all_ok()),
        "a batch of 1000 operations returns 1000 results (got {})",
        said(&executed)
    );
    assert_eq!(routes_under(&ns, "10.101."), 1000, "and installs 1000 routes");

    // Replies to failed operations are larger: they echo the request. The
    // same thousand again are a thousand `EEXIST`, on a dispatcher too,
    // where a lost reply used to end in the operation timeout.
    for (mode, conn) in [
        ("mutex", ns.connection()?),
        ("dispatcher", ns.connection()?.with_dispatcher()),
    ] {
        let mut batch = conn.batch();
        for i in 0..1000u32 {
            batch = batch.add_route(Ipv4Route::new(Ipv4Addr::from(0x0a65_0000 + i), 32).dev_index(dm0));
        }
        let executed = tokio::time::timeout(Duration::from_secs(60), batch.execute())
            .await
            .expect("the batch answers within a minute");
        let results = executed.map_err(|e| e.with_context(format!("{mode}: a batch of failures")))?;
        assert_eq!(results.len(), 1000, "{mode}");
        assert_eq!(
            results.errors().filter(|(_, e)| e.is_already_exists()).count(),
            1000,
            "{mode}: every operation reports the route that exists"
        );
    }
    Ok(())
}

/// #946: a time too large for a `Duration` is an error, not a panic.
#[test]
fn a_time_too_large_to_hold_is_refused() {
    let parsed =
        std::panic::catch_unwind(|| nlink::util::parse::get_time("100000000000000000000s"));
    assert!(
        matches!(parsed, Ok(Err(_))),
        "get_time(\"100000000000000000000s\") returns an error (it {})",
        if parsed.is_err() {
            "panicked"
        } else {
            "returned a value"
        }
    );
}

/// #944: a stream dump lists what the dump answered. A notification that
/// carries the dump's sequence number (the kernel stamps one with the seq
/// of the request that caused it, and another socket's request can have
/// any) is not part of it.
#[tokio::test]
async fn a_stream_dump_lists_no_notification() -> nlink::Result<()> {
    use nlink::netlink::RtnetlinkGroup;
    use std::net::IpAddr;
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-dumpmc")?;
    // More links than the dump's first datagram holds, so the dump is
    // still running when the notification is queued behind it.
    many_links(&ns, 300)?;
    let address: IpAddr = Ipv4Addr::new(10, 44, 0, 1).into();

    for (mode, conn) in [
        ("mutex", ns.connection()?),
        ("dispatcher", ns.connection()?.with_dispatcher()),
    ] {
        let other = ns.connection()?;
        let dm0 = other.get_link_by_name("dm0").await?.expect("dm0").ifindex();
        other.add_address_by_index(dm0, address, 32).await?;
        let links = other.get_links().await?.len();

        conn.subscribe(&[RtnetlinkGroup::Ipv4Addr])?;
        // The stream's request takes the sequence number after this one.
        for _ in 0..64 {
            conn.socket().next_seq();
        }
        let seq = conn.socket().next_seq() + 1;
        let mut stream = conn.stream_links().await?;

        // Another socket deletes an address with a request of that same
        // sequence number: its `RTM_DELADDR` notification carries it. An
        // address is not a link, so the link dump is not interrupted.
        while other.socket().next_seq() + 1 < seq {}
        other.del_address_by_index(dm0, address, 32).await?;

        let mut listed = Vec::new();
        while let Some(link) = stream.next().await {
            let link = link.map_err(|e| e.with_context(format!("{mode}: an item of the link dump")))?;
            listed.push((link.ifindex(), link.name().map(str::to_string)));
        }
        let strangers: Vec<_> = listed.iter().filter(|(_, name)| name.is_none()).collect();
        assert!(
            listed.len() == links && strangers.is_empty(),
            "{mode}: the stream lists the {links} links and nothing else \
             ({} listed; without a name: {strangers:?})",
            listed.len()
        );
    }
    Ok(())
}

/// #943: NFLOG delivers packets by unicast, with sequence number 0, to the
/// socket that bound the group. A dispatcher connection hands them to its
/// event stream as a plain one does.
#[tokio::test]
async fn nflog_delivers_on_a_dispatcher_connection() -> nlink::Result<()> {
    use nlink::netlink::nftables::LogExpr;
    use nlink::netlink::nftables::config::NftablesConfig;
    use nlink::netlink::nftables::types::{BaseChain, Family, FilterHook, Priority};
    use nlink::netlink::{Nflog, Nftables};
    use std::net::SocketAddr;
    require_root!();
    nlink::require_modules!("nf_tables", "nft_log", "nfnetlink_log", "veth");

    let pair = crate::common::topo::NsPair::new("rg-nflog", 97).await?;
    let b = NftablesConfig::new().table("f", Family::Inet, |t| {
        t.chain("in", |c| c.base(BaseChain::filter(FilterHook::Input, Priority::Filter)))
            .rule_keyed("in", "log", |r| {
                r.match_udp_dport(7991).expr(LogExpr::new().group(6).prefix("core: "))
            })
    });
    let nft = pair.b.connection_for::<Nftables>()?;
    b.diff(&nft).await?.apply(&nft).await?;

    let nflog = pair.b.connection_for::<Nflog>()?.with_dispatcher();
    nflog.bind_group(6, 0xffff).await?;
    let mut packets = nflog.events().await;
    let delivered =
        crate::common::traffic::deliver_udp(&pair.a, &pair.b, SocketAddr::from((pair.b_addr, 7991)), 1);
    assert_eq!(delivered, 1);

    let packet = crate::common::events::expect_event(
        &mut packets,
        Duration::from_secs(5),
        "the logged datagram, on a dispatcher connection",
        |p: &nlink::netlink::nflog::NflogPacket| p.prefix.as_deref() == Some("core: "),
    )
    .await?;
    assert_eq!(packet.group, 6);
    // Requests still answer while the stream is open: what a dispatcher is
    // for.
    nflog.bind_group(7, 0xffff).await?;
    Ok(())
}

/// #948: a dispatcher connection starts its driver on the runtime of its
/// first request. When that runtime is gone and the connection is used
/// from the one it was made on, the driver is started again: the request
/// used to wait out the operation timeout for an answer nobody read.
/// Needs no privilege.
#[test]
fn a_dispatcher_connection_outlives_the_runtime_of_its_first_request() {
    let home = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let conn = {
        let _in_home = home.enter();
        nlink::Connection::<nlink::Route>::new().expect("connection").with_dispatcher()
    };

    // A short-lived runtime makes the first request, and is dropped.
    let first = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let links = first.block_on(conn.get_links()).expect("a link dump");
    assert!(!links.is_empty());
    drop(first);

    let answer = home.block_on(async { tokio::time::timeout(Duration::from_secs(5), conn.get_links()).await });
    let links = answer
        .expect("the request answers instead of waiting for a driver that is gone")
        .expect("and lists the links");
    assert!(!links.is_empty());
    drop(conn);
}
