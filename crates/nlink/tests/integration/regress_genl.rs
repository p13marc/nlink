//! Regression tests for the Generic Netlink findings of the 2026-12-12
//! pre-release review (#1019).
//!
//! Each test states what should hold; the assertion a known bug breaks is a
//! `known_bug!` naming its issue.

use std::time::Duration;

use nlink::netlink::genl::ethtool::EthtoolEvent;
use nlink::netlink::link::VethLink;
use nlink::netlink::{Connection, Ethtool, Mptcp};
use tokio_stream::StreamExt;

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
    known_bug!(
        975,
        !message.contains("missing required inputs"),
        "the kernel reads the token and the address id in the request (it answered: {message})"
    );
    Ok(())
}

/// #976: a features change arrives as a features event. Notifications were
/// matched against the `*_GET` command ids, and the kernel sends `*_NTF`
/// ones, so every one arrived as `Unknown`.
#[tokio::test]
async fn an_ethtool_features_change_arrives_as_a_features_event() -> nlink::Result<()> {
    require_root!();
    nlink::require_modules!("veth");
    let ns = TestNamespace::new("rg-ethntf")?;
    let conn = ns.connection()?;
    conn.add_link(VethLink::new("ve0", "ve1")).await?;
    let ethtool: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;
    let watcher: Connection<Ethtool> = Connection::new_in_async(ns.name()).await?;
    watcher.subscribe()?;
    let mut events = watcher.events().await;
    let feature = "tx-tcp-segmentation";
    assert!(
        ethtool.get_features("ve0").await?.active.is_set(feature),
        "a new veth has {feature} on"
    );

    ethtool.set_features("ve0", |f| f.disable(feature)).await?;

    let event = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("the change sends a notification within 5 s")
        .expect("the event stream is open")?;
    known_bug!(
        976,
        matches!(event, EthtoolEvent::FeaturesChanged { .. }),
        "the notification is a FeaturesChanged event (it is {event:?})"
    );
    Ok(())
}
