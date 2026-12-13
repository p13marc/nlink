//! Plan 159 `ConnectionPool<P>` + Plan 162 `invalidate(self)` —
//! end-to-end behaviour of the bounded mpsc-channel-backed pool.
//!
//! Mirrors §5.6 of `plans/166-0.17-integration-test-backfill-plan.md`
//! (5 scenarios) plus a Plan 162 sanity check that the consume-self
//! `invalidate(self)` shape is honoured at runtime (the rustdoc
//! `compile_fail` block in `pooled.rs` already enforces it at
//! compile time).

use std::{sync::Arc, time::Duration};

use nlink::netlink::events::NetworkEvent;
use nlink::netlink::link::DummyLink;
use nlink::{ConnectionPool, ConnectionPoolBuilder, Route, RtnetlinkGroup};
use tokio_stream::StreamExt;

use crate::common::TestNamespace;
use crate::common::events::expect_event_without;

/// Use up sequence numbers on a pooled connection's socket, so it can be
/// told from a new one: a socket numbers its requests from 1, and the
/// kernel hands a new socket the port id of the one just closed.
fn mark(conn: &nlink::Connection<Route>) {
    for _ in 0..1000 {
        conn.socket().next_seq();
    }
}

/// Whether `conn` is a socket [`mark`]ed earlier, not a new one.
fn marked(conn: &nlink::Connection<Route>) -> bool {
    conn.socket().next_seq() > 1000
}

#[tokio::test]
async fn pool_parallel_fanout_across_threads() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");

    let ns = TestNamespace::new("pool-fanout")?;
    let conn = ns.connection()?;
    for i in 0..3 {
        conn.add_link(DummyLink::new(format!("d{i}"))).await?;
    }

    let pool: Arc<ConnectionPool<Route>> = Arc::new(
        ConnectionPoolBuilder::<Route>::new()
            .namespace(ns.name())
            .size(4)
            .build()
            .await?,
    );

    // Spawn 8 acquires in parallel against a pool of 4 — second
    // wave must wait then succeed.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&pool);
        handles.push(tokio::spawn(async move {
            let guard = p.acquire().await?;
            let _ = guard.get_links().await?;
            Ok::<_, nlink::Error>(())
        }));
    }
    for h in handles {
        h.await.expect("task must not panic")?;
    }
    Ok(())
}

#[tokio::test]
async fn pool_acquire_times_out_when_exhausted() -> nlink::Result<()> {
    require_root!();

    let ns = TestNamespace::new("pool-exhausted")?;
    let pool = ConnectionPoolBuilder::<Route>::new()
        .namespace(ns.name())
        .size(1)
        .acquire_timeout(Duration::from_millis(100))
        .build()
        .await?;

    // Hold the one connection, then race a second acquire.
    let _held = pool.acquire().await?;
    match pool.acquire().await {
        Ok(_) => panic!("second acquire must NOT succeed while the pool is held"),
        Err(e) if e.is_pool_exhausted() => Ok(()),
        Err(other) => panic!("expected PoolExhausted; got {other:?}"),
    }
}

#[tokio::test]
async fn pool_acquire_blocks_then_succeeds_after_release() -> nlink::Result<()> {
    require_root!();

    let ns = TestNamespace::new("pool-block-release")?;
    let pool = Arc::new(
        ConnectionPoolBuilder::<Route>::new()
            .namespace(ns.name())
            .size(1)
            .acquire_timeout(Duration::from_secs(5))
            .build()
            .await?,
    );

    let held = pool.acquire().await?;

    // Spawn a waiter — it should block until we drop `held`. The
    // spawned task takes its own Arc clone and drops the guard
    // inside the task so the guard's borrow lifetime stays local.
    let waiter = {
        let p = Arc::clone(&pool);
        tokio::spawn(async move {
            let g = p.acquire().await?;
            drop(g);
            Ok::<_, nlink::Error>(())
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished(), "waiter must still be blocked");

    drop(held);
    waiter
        .await
        .expect("waiter must not panic")
        .expect("waiter must acquire once we release");
    Ok(())
}

#[tokio::test]
async fn pool_invalidate_drops_connection_and_pool_keeps_working() -> nlink::Result<()> {
    require_root!();

    let ns = TestNamespace::new("pool-invalidate")?;
    let pool = ConnectionPoolBuilder::<Route>::new()
        .namespace(ns.name())
        .size(2)
        .acquire_timeout(Duration::from_secs(2))
        .build()
        .await?;

    // Acquire + invalidate (Plan 162 consume-self).
    let guard = pool.acquire().await?;
    guard.invalidate();

    // The remaining pooled connection is still usable.
    let other = pool.acquire().await?;
    let _ = other.get_links().await?;
    Ok(())
}

/// 0.19 Finding C — `PooledConnection::invalidate` schedules an
/// async replenish so the pool's effective capacity is restored
/// instead of decaying with each invalidate. Pre-fix, every
/// invalidate permanently shrank the pool by one connection;
/// after N invalidates a pool of size N would deadlock on every
/// subsequent `acquire()`.
///
/// Test: build a pool of size 2; invalidate ALL connections in
/// rapid succession; assert subsequent acquires still succeed
/// within a generous timeout (the replenish runs on a tokio
/// spawn and takes a few ms per Connection construction).
#[tokio::test]
async fn pool_invalidate_replenishes_capacity() -> nlink::Result<()> {
    require_root!();

    let ns = TestNamespace::new("pool-replenish")?;
    let pool = ConnectionPoolBuilder::<Route>::new()
        .namespace(ns.name())
        .size(2)
        .acquire_timeout(Duration::from_secs(5))
        .build()
        .await?;

    // Drain + invalidate both connections.
    let g1 = pool.acquire().await?;
    let g2 = pool.acquire().await?;
    g1.invalidate();
    g2.invalidate();

    // Allow the spawn'd replenish tasks to run. 200ms is plenty
    // for two RTNETLINK Connection::new() calls + a setns each.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Pool capacity should be back to 2. Acquire both freshly.
    let g3 = pool.acquire().await?;
    let g4 = pool.acquire().await?;

    // Both work.
    let _ = g3.get_links().await?;
    let _ = g4.get_links().await?;

    Ok(())
}

#[tokio::test]
async fn pool_for_namespace_isolates_per_netns() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");

    let ns_a = TestNamespace::new("pool-iso-a")?;
    let ns_b = TestNamespace::new("pool-iso-b")?;

    // Put a unique dummy in each namespace.
    ns_a.connection()?
        .add_link(DummyLink::new("uniq_a"))
        .await?;
    ns_b.connection()?
        .add_link(DummyLink::new("uniq_b"))
        .await?;

    // One by name, one by an open handle (#532).
    let pool_a = ConnectionPool::<Route>::new_in(ns_a.name(), 2).await?;
    let b = nlink::netlink::namespace::Netns::open(ns_b.name())?;
    let pool_b = ConnectionPool::<Route>::new_in(&b, 2).await?;
    assert_eq!(pool_a.namespace(), Some(ns_a.name()));
    assert_eq!(pool_b.namespace(), Some(ns_b.name()));

    let conn_a = pool_a.acquire().await?;
    let conn_b = pool_b.acquire().await?;

    let names_a: Vec<_> = conn_a
        .get_links()
        .await?
        .iter()
        .filter_map(|l| l.name().map(str::to_owned))
        .collect();
    let names_b: Vec<_> = conn_b
        .get_links()
        .await?
        .iter()
        .filter_map(|l| l.name().map(str::to_owned))
        .collect();

    assert!(
        names_a.iter().any(|n| n == "uniq_a"),
        "pool A must see ns A's link"
    );
    assert!(
        !names_a.iter().any(|n| n == "uniq_b"),
        "pool A must NOT see ns B's link"
    );
    assert!(
        names_b.iter().any(|n| n == "uniq_b"),
        "pool B must see ns B's link"
    );
    assert!(
        !names_b.iter().any(|n| n == "uniq_a"),
        "pool B must NOT see ns A's link"
    );
    Ok(())
}

/// #997: a pooled connection its borrower subscribed is not handed to the
/// next borrower. It went back as it was, so the next one read the
/// previous one's notifications from a socket it never subscribed. The
/// pool closes it and builds another when one is asked for.
#[tokio::test]
async fn a_pooled_connection_that_was_subscribed_is_not_handed_out_again() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");

    let ns = TestNamespace::new("pool-dirty-sub")?;
    let pool = ConnectionPoolBuilder::<Route>::new()
        .namespace(ns.name())
        .size(1)
        .acquire_timeout(Duration::from_secs(5))
        .build()
        .await?;

    // A borrow that leaves the connection as it found it returns it.
    let clean = pool.acquire().await?;
    mark(&clean);
    let _ = clean.get_links().await?;
    drop(clean);
    let again = pool.acquire().await?;
    assert!(marked(&again), "a clean connection is reused");

    // This one subscribes.
    again.subscribe(&[RtnetlinkGroup::Link])?;
    assert_eq!(again.subscribed_groups(), [1], "RTNLGRP_LINK");
    drop(again);

    // The only connection of the pool was closed: this acquire builds
    // its replacement, well inside the timeout.
    let next = tokio::time::timeout(Duration::from_secs(2), pool.acquire())
        .await
        .expect("the pool builds the replacement on demand")?;
    assert!(next.subscribed_groups().is_empty(), "handed out subscribed: {:?}", next.subscribed_groups());
    assert!(!marked(&next), "another socket, not the subscribed one");

    // And it hears nothing it did not ask for: the link made here is
    // not on its event stream; the address it subscribes to next is.
    let maker = ns.connection()?;
    maker.add_link(DummyLink::new("p0")).await?;
    next.subscribe(&[RtnetlinkGroup::Ipv4Addr])?;
    let mut events = next.events().await;
    maker
        .add_address(nlink::netlink::addr::Ipv4Address::new("p0", std::net::Ipv4Addr::new(10, 96, 0, 1), 24))
        .await?;
    expect_event_without(
        &mut events,
        Duration::from_secs(5),
        "p0's address",
        |e: &NetworkEvent| matches!(e, NetworkEvent::NewAddress(_)),
        |e: &NetworkEvent| matches!(e, NetworkEvent::NewLink(_)),
    )
    .await?;
    drop(events);
    // It subscribed in turn, so it is replaced too; a borrower that
    // subscribes and unsubscribes also had notifications queued.
    drop(next);
    let third = pool.acquire().await?;
    third.subscribe(&[RtnetlinkGroup::Link])?;
    third.unsubscribe_all()?;
    mark(&third);
    drop(third);
    let fourth = pool.acquire().await?;
    assert!(!marked(&fourth), "subscribed, then unsubscribed: still replaced");
    Ok(())
}

/// #997: a pooled connection with a dump its borrower did not read to
/// the end is not handed out with it (#937), and a pool that closed a
/// connection keeps its size: a waiter is woken when one is closed, and
/// every slot can still be borrowed at once.
#[tokio::test]
async fn a_pooled_connection_with_a_dump_in_flight_is_replaced() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");

    let ns = TestNamespace::new("pool-dirty-dump")?;
    // More links than one batched receive drains (`syscall_batch`): a link
    // is about 1.4 KiB, a dump datagram 28 KiB, and a batch 32 datagrams,
    // so 300 links (16 datagrams) were read whole by the first poll, which
    // left nothing in flight to replace.
    const LINKS: usize = 1000;
    ns.exec(
        "sh",
        &[
            "-c",
            &format!("i=0; while [ $i -lt {LINKS} ]; do echo \"link add dm$i type dummy\"; i=$((i+1)); done | ip -batch -"),
        ],
    )?;
    let pool = Arc::new(
        ConnectionPoolBuilder::<Route>::new()
            .namespace(ns.name())
            .size(2)
            .acquire_timeout(Duration::from_secs(5))
            .build()
            .await?,
    );

    let a = pool.acquire().await?;
    let b = pool.acquire().await?;
    mark(&a);
    mark(&b);
    {
        let mut links = a.stream_links().await?;
        assert!(matches!(links.next().await, Some(Ok(_))), "the stream yields a link");
        // Dropped here with most of the dump unread.
    }

    // Both slots are out. This waits for one, and is woken by the drop
    // of the dirtied connection, which puts nothing back in the pool.
    let waiter = {
        let pool = Arc::clone(&pool);
        tokio::spawn(async move {
            let conn = pool.acquire().await?;
            let old = marked(&conn);
            let links = conn.get_links().await?.len();
            Ok::<_, nlink::Error>((old, links))
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(a);
    let (old, links) = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("the waiter is woken when the dirtied connection is closed")
        .expect("no panic")?;
    assert!(!old, "a new connection, not the one with the dump");
    assert!(links >= LINKS, "and its dump is whole ({links})");

    // The pool still has two slots.
    drop(b);
    let one = pool.acquire().await?;
    let two = tokio::time::timeout(Duration::from_secs(2), pool.acquire())
        .await
        .expect("the second slot is there")?;
    assert!(one.get_links().await?.len() >= LINKS && two.get_links().await?.len() >= LINKS);
    // One of them is `b`, returned clean; the other the replacement.
    assert!(marked(&one) != marked(&two), "b went back to the pool as it was");
    Ok(())
}
