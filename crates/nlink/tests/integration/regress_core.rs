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
/// and refuses another on that socket until then.
#[tokio::test]
async fn a_dump_after_a_stream_dropped_early_succeeds() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("dummy");
    let ns = TestNamespace::new("rg-dumpdrop")?;
    many_links(&ns, 300)?;
    let conn = ns.connection()?;
    {
        let mut links = conn.stream_links().await?;
        let first = links.next().await;
        assert!(matches!(first, Some(Ok(_))), "the stream yields a link");
    }

    let next = conn.get_links().await;

    known_bug!(
        937,
        next.as_ref().is_ok_and(|links| links.len() >= 300),
        "the dump after a dropped stream lists every link (got {})",
        said(&next)
    );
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

    known_bug!(
        938,
        answer.is_ok(),
        "a second dump answers while a stream is alive, instead of waiting past its own 1 s timeout"
    );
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
    known_bug!(
        939,
        results.all_ok() && installed == 10,
        "ten batched device routes are installed ({} succeeded, ip lists {installed}; first error: {:?})",
        results.success_count(),
        results.errors().next().map(|(_, e)| e.to_string())
    );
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

    known_bug!(
        940,
        executed.as_ref().is_ok_and(|results| results.len() == 1000),
        "a batch of 1000 operations returns 1000 results (got {})",
        said(&executed)
    );
    Ok(())
}

/// #946: a time too large for a `Duration` is an error, not a panic.
#[test]
fn a_time_too_large_to_hold_is_refused() {
    let parsed =
        std::panic::catch_unwind(|| nlink::util::parse::get_time("100000000000000000000s"));
    known_bug!(
        946,
        matches!(parsed, Ok(Err(_))),
        "get_time(\"100000000000000000000s\") returns an error (it {})",
        if parsed.is_err() {
            "panicked"
        } else {
            "returned a value"
        }
    );
}
