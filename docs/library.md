# nlink Library Usage

This document covers library usage patterns for the nlink crate.

## Quick Start

```rust,no_run
use nlink::netlink::{Connection, Route};

#[tokio::main]
async fn main() -> nlink::Result<()> {
    let conn = Connection::<Route>::new()?;
    
    // Query interfaces
    let links = conn.get_links().await?;
    for link in &links {
        println!("{}: {} (up={})", 
            link.ifindex(), 
            link.name_or("?"),
            link.is_up());
    }
    
    // Modify interface state
    conn.set_link_up("eth0").await?;
    conn.set_link_mtu("eth0", 9000).await?;
    
    Ok(())
}
```

## Network Namespaces

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route, Generic};
use nlink::netlink::namespace;

// Connect to a named namespace (created via `ip netns add myns`)
// Functions are generic over protocol type
let conn: Connection<Route> = Connection::new_in("myns")?;
let links = conn.get_links().await?;

// Connect by PID (e.g., container process)
let conn: Connection<Route> = Connection::new_in(namespace::NetnsRef::Pid(1234))?;

// Connect by path
let conn: Connection<Route> = Connection::new_in(std::path::Path::new("/proc/1234/ns/net"))?;

// Generic connections work too (e.g., for WireGuard in a namespace)
let genl: Connection<Generic> = Connection::new_in("myns")?;

// GENL protocols need async family resolution — use connection_for_async:
use nlink::netlink::Wireguard;
let wg: Connection<Wireguard> = Connection::new_in_async("myns").await?;
// Also works with: Macsec, Mptcp, Ethtool, Nl80211, Devlink

// List available namespaces
for ns in namespace::list()? {
    println!("Namespace: {}", ns);
}

// Create/delete a persistent netns at the `ip netns` convention path
// (/var/run/netns/<name>):
namespace::create("myns")?;
namespace::delete("myns")?;

// Or persist it at an application-owned path — clearer ownership, no
// collisions with operator `ip netns add`. create_path materializes the
// parent directory (rolled back on failure); delete_path removes only the
// marker file, leaving the directory tree for the caller to own.
namespace::create_path("/run/myapp/netns/tenant-a")?;
namespace::delete_path("/run/myapp/netns/tenant-a")?;
# Ok(())
# }
```

## Event Monitoring

### Basic Event Stream

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route, RtnetlinkGroup, NetworkEvent};
use tokio_stream::StreamExt;

let mut conn = Connection::<Route>::new()?;
conn.subscribe(&[RtnetlinkGroup::Link, RtnetlinkGroup::Ipv4Addr, RtnetlinkGroup::Tc])?;

let mut events = conn.events().await;
while let Some(result) = events.next().await {
    match result? {
        NetworkEvent::NewLink(link) => println!("Link added: {}", link.name_or("?")),
        NetworkEvent::NewAddress(addr) => println!("Address added: {:?}", addr.address()),
        _ => {}
    }
}
# Ok(())
# }
```

`NetworkEvent` covers links, addresses, routes, neighbors, FDB, TC
(qdisc/class/filter/action) and — since 0.24 (#165) — policy-routing
rules (`NewRule`/`DelRule`), nexthop objects
(`NewNexthop`/`DelNexthop`), namespace IDs (`NewNsId`/`DelNsId`) and
the bridge multicast DB (`NewMdb`/`DelMdb`), with matching
`RtnetlinkGroup::{Nexthop, Mdb}` subscriptions. `subscribe_all()`
joins every typed-event group. The enum is `#[non_exhaustive]` —
always keep a `_ => {}` arm.

### Namespace-aware Monitoring

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route, RtnetlinkGroup, namespace};
use tokio_stream::StreamExt;

// Monitor events in a named namespace
let mut conn: Connection<Route> = Connection::new_in("myns")?;
conn.subscribe(&[RtnetlinkGroup::Link, RtnetlinkGroup::Tc])?;
let mut events = conn.events().await;

// Or by PID
let mut conn: Connection<Route> = Connection::new_in(namespace::NetnsRef::Pid(1234))?;
conn.subscribe(&[RtnetlinkGroup::Link])?;

// Or by path
let mut conn = Connection::<Route>::new_in(std::path::Path::new("/proc/1234/ns/net"))?;
conn.subscribe_all()?;
# Ok(())
# }
```

## Watching Namespace Changes

Two complementary approaches for monitoring network namespace lifecycle:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{NamespaceWatcher, NamespaceEvent};
use nlink::{Connection, NetworkEvent, Route, RtnetlinkGroup};
use tokio_stream::StreamExt;

// Option 1: Filesystem-based watching (feature: namespace_watcher)
// Watches /var/run/netns/ for named namespace creation/deletion
let mut watcher = NamespaceWatcher::new().await?;

while let Some(event) = watcher.recv().await? {
    match event {
        NamespaceEvent::Created { name } => println!("Created: {}", name),
        NamespaceEvent::Deleted { name } => println!("Deleted: {}", name),
        _ => {}
    }
}

// Atomically list existing + watch for changes (no race condition)
let (existing, mut watcher) = NamespaceWatcher::list_and_watch().await?;
println!("Existing: {:?}", existing);

// Option 2: Netlink-based events (always available)
// RTM_NEWNSID/RTM_DELNSID, as events on an ordinary stream
let conn = Connection::<Route>::new()?;
conn.subscribe(&[RtnetlinkGroup::NsId])?;
let mut events = conn.events().await;

while let Some(event) = events.next().await {
    match event? {
        NetworkEvent::NewNsId(m) => println!("New NSID {:?}: pid={:?}", m.nsid(), m.pid()),
        NetworkEvent::DelNsId(m) => println!("Deleted NSID {:?}", m.nsid()),
        _ => {}
    }
}
# Ok(())
# }
```

## Reflector / Watch-Cache

Keep an in-memory cache continuously up to date from an event stream —
the `kube-rs` reflector pattern, built on the resync types (no extra
dependency). `Store<K, V>` is a cheap-to-clone, read-only handle over a
shared map; `stream.reflect(store, classify)` is a pass-through adapter
that updates the store from every item it forwards.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# let conn = nlink::Connection::<nlink::Route>::new()?;
# let ifindex = 1;
use std::sync::Arc;

use nlink::{Store, StoreOp};
use nlink::netlink::reflector::ReflectExt;     // the stream combinator
use nlink::netlink::events::NetworkEvent;
use nlink::netlink::resync::ConnectionFactory;
use tokio_stream::StreamExt;

// The resync stream redumps through a fresh connection after an overflow.
let factory: ConnectionFactory<nlink::Route> =
    Arc::new(|| Box::pin(async { nlink::Connection::<nlink::Route>::new() }));
let store: Store<u32, NetworkEvent> = Store::new();
let reader = store.clone();                     // clones share the map

// Drive the reflector in the background; classify each event into a
// StoreOp. The typed event enum already encodes add-vs-delete.
let watch = conn.into_events_with_resync(factory).await?.reflect(store, |ev| {
    match ev {
        NetworkEvent::NewLink(l) => StoreOp::Upsert(l.ifindex()),
        NetworkEvent::DelLink(l) => StoreOp::Remove(l.ifindex()),
        _ => StoreOp::Ignore,
    }
});
tokio::spawn(async move {
    let mut watch = watch;
    while watch.next().await.is_some() {}       // pass-through; just drain
});

// Read the cache from anywhere.
println!("{} links tracked", reader.len());
let link = reader.get(&ifindex);
# Ok(())
# }
```

After an `ENOBUFS` overflow the resync window replays the full state;
the reflector stages that snapshot and swaps it in atomically at
`ResyncEnd`, so the cache *replaces* stale state rather than merging
into it. (The `backon`-based reconnect backoff is intentionally left to
the caller's spawn loop — see `netlink::resync_ext`.)

### Dispatcher mode — events + requests on one connection

A plain `Connection<P>` serializes request/response through an internal
mutex, so a long-lived event subscriber blocks concurrent requests
until it's dropped. Opt into **dispatcher mode** when one connection
must serve a long-lived stream *and* concurrent requests:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::{Connection, Route};
let conn = std::sync::Arc::new(Connection::<Route>::new()?.with_dispatcher());
conn.subscribe_all()?;
let mut events = conn.events().await;     // long-lived subscriber…
let links = conn.get_links().await?;      // …no longer blocks this request
# Ok(())
# }
```

A single background driver owns `recv` and demultiplexes frames by
`nlmsg_seq`, so events, streaming dumps, and unicast requests coexist.
The default stays the lean mutex (no background task); reach for
`with_dispatcher()` only when you need the concurrency. For genuinely
parallel *dumps*, use `ConnectionPool<P>` (one socket per task — the
kernel serializes dumps per socket). See CLAUDE.md §Concurrency.

## Traffic Control (TC)

### Adding Qdiscs

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route, namespace};
use nlink::netlink::tc::NetemConfig;
use std::time::Duration;

let conn: Connection<Route> = Connection::new_in("myns")?;

// Get interface index via netlink (namespace-aware)
let link = conn.get_link_by_name("eth0").await?.ok_or("no eth0 in myns")?;

let netem = NetemConfig::new()
    .delay(Duration::from_millis(100))
    .loss(nlink::Percent::new(1.0))
    .build();

// Use ifindex for namespace-aware operations
conn.add_qdisc_by_index(link.ifindex(), netem).await?;

// All TC methods have *_by_index variants:
// - add_qdisc_by_index / add_qdisc_by_index_full
// - del_qdisc_by_index / del_qdisc_by_index_full  
// - replace_qdisc_by_index / replace_qdisc_by_index_full
// - change_qdisc_by_index / change_qdisc_by_index_full
# Ok(())
# }
```

### Reading Existing TC Configurations

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::tc_options::QdiscOptions;

let conn = Connection::<Route>::new()?;
let qdiscs = conn.get_qdiscs_by_name("eth0").await?;

for qdisc in &qdiscs {
    // Quick type checks
    if qdisc.is_netem() && qdisc.is_root() {
        println!("Found root netem qdisc");
    }
    
    // Use options() for all qdisc types - returns parsed QdiscOptions enum
    match qdisc.options() {
        Some(QdiscOptions::Netem(netem)) => {
            println!("delay: {:?}, jitter: {:?}", netem.delay(), netem.jitter());
            println!("loss: {:?}, duplicate: {:?}", netem.loss(), netem.duplicate());
            
            if let Some(rate) = netem.rate_bps() {
                println!("rate: {} bytes/sec", rate);
            }
            
            // Loss models (Gilbert-Intuitive or Gilbert-Elliot)
            if let Some(loss_model) = netem.loss_model() {
                use nlink::netlink::tc_options::NetemLossModel;
                match loss_model {
                    NetemLossModel::GilbertIntuitive { p13, p31, .. } => {
                        println!("4-state loss model: p13={:.2}%, p31={:.2}%", p13, p31);
                    }
                    NetemLossModel::GilbertElliot { p, r, h, .. } => {
                        println!("2-state loss model: p={:.2}%, r={:.2}%, h={:.2}%", p, r, h);
                    }
                    _ => {}
                }
            }
        }
        Some(QdiscOptions::FqCodel(fq)) => {
            println!("fq_codel: target={:?}, interval={:?}", fq.target(), fq.interval());
        }
        Some(QdiscOptions::Htb(htb)) => {
            println!("htb: default class={:?}", htb.default_class());
        }
        Some(QdiscOptions::Tbf(tbf)) => {
            println!("tbf: rate={:?}", tbf.rate());
        }
        _ => {}
    }
}
# Ok(())
# }
```

### Monitoring TC Statistics

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use std::collections::HashMap;
use std::time::Duration;

let conn = Connection::<Route>::new()?;
// The previous sample of each qdisc, by handle.
let mut prev = HashMap::new();

loop {
    let qdiscs = conn.get_qdiscs_by_name("eth0").await?;

    for qdisc in &qdiscs {
        // Real-time rate from kernel's rate estimator
        println!("Rate: {} bps, {} pps", qdisc.bps(), qdisc.pps());

        // Calculate deltas from the previous sample of the same qdisc
        if let Some(curr) = qdisc.stats_basic() {
            if let Some(before) = prev.insert(qdisc.handle_raw(), *curr) {
                let delta = curr.delta(&before);
                println!("Delta: {} bytes, {} packets", delta.bytes, delta.packets);
            }
        }
    }

    tokio::time::sleep(Duration::from_secs(1)).await;
}
# Ok(())
# }
```

## Tunnel Management

### Creating Tunnels

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::link::{GreLink, VxlanLink, VtiLink};
use std::net::Ipv4Addr;

let conn = Connection::<Route>::new()?;

// GRE tunnel
conn.add_link(GreLink::new("gre1")
    .local(Ipv4Addr::new(192, 168, 1, 1))
    .remote(Ipv4Addr::new(192, 168, 1, 2))
    .ttl(64)
    .key(100)
).await?;

// VXLAN tunnel
conn.add_link(VxlanLink::new("vxlan0", 100)  // VNI = 100
    .local(Ipv4Addr::new(10, 0, 0, 1))
    .remote(Ipv4Addr::new(10, 0, 0, 2))
    .port(4789)
    .learning(true)
).await?;

// VTI for IPsec
conn.add_link(VtiLink::new("vti0")
    .local(Ipv4Addr::new(192, 168, 1, 1))
    .remote(Ipv4Addr::new(192, 168, 1, 2))
    .ikey(100)
    .okey(100)
).await?;
# Ok(())
# }
```

### Tunnel Modification Limitations

**Important:** Tunnel parameters are immutable after creation. This is a Linux kernel limitation.

**What CAN be changed:**
- Interface state (up/down)
- MTU
- Interface name
- MAC address
- Master device (bridge membership)
- Network namespace

**What CANNOT be changed (requires delete + recreate):**
- Tunnel endpoints (local/remote IP)
- Tunnel keys
- TTL, TOS, encapsulation flags
- VXLAN VNI, port settings
- Any `IFLA_LINKINFO_DATA` parameter

### Safe Tunnel Replacement

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::link::GreLink;
use std::net::Ipv4Addr;

let conn = Connection::<Route>::new()?;

// To change tunnel parameters, delete and recreate:
conn.del_link("gre1").await?;
conn.add_link(GreLink::new("gre1")
    .local(Ipv4Addr::new(192, 168, 1, 1))
    .remote(Ipv4Addr::new(10, 0, 0, 1))  // New remote
    .ttl(128)  // New TTL
).await?;
# Ok(())
# }
```

For zero-downtime changes, create a new tunnel with a temporary name, migrate traffic, then rename:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::link::GreLink;
# use std::net::Ipv4Addr;
# let conn = nlink::Connection::<nlink::Route>::new()?;
# let (local, new_remote) = (Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(10, 0, 0, 1));
// 1. Create new tunnel with temp name
conn.add_link(GreLink::new("gre1_new")
    .remote(new_remote)
    .local(local)
).await?;

// 2. Update routing to use new tunnel
// ... (application-specific)

// 3. Delete old tunnel and rename new one
conn.del_link("gre1").await?;
conn.set_link_name("gre1_new", "gre1").await?;
# Ok(())
# }
```

## WireGuard via Generic Netlink

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Wireguard};
use nlink::netlink::genl::wireguard::AllowedIp;
use std::net::{Ipv4Addr, SocketAddrV4};

let wg = Connection::<Wireguard>::new_async().await?;

// Get device information
let device = wg.get_device("wg0").await?;
println!("Public key: {:?}", device.public_key);
println!("Listen port: {:?}", device.listen_port);

for peer in &device.peers {
    println!("Peer: {:?}", peer.public_key);
    println!("  Endpoint: {:?}", peer.endpoint);
    println!("  RX: {} bytes, TX: {} bytes", peer.rx_bytes, peer.tx_bytes);
}

// Configure device (requires root)
let private_key = [0u8; 32]; // Your private key
wg.set_device("wg0", |dev| {
    dev.private_key(private_key)
       .listen_port(51820)
}).await?;

// Add a peer
let peer_pubkey = [0u8; 32];
wg.set_peer("wg0", peer_pubkey, |peer| {
    peer.endpoint(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 51820).into())
        .persistent_keepalive(25)
        .allowed_ip(AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 0), 24))
        .replace_allowed_ips()
}).await?;

// Remove a peer
wg.del_peer("wg0", peer_pubkey).await?;
# Ok(())
# }
```

Declarative counterpart: `WireguardConfig` (diff/apply, `wg-quick`
import via `from_wg_quick`). Since 0.24 (#169) a declared-but-absent
device no longer fails the diff — it lands in
`WireguardConfigDiff::devices_to_add`, and
`WireguardConfig::ensure_devices(&route_conn)` creates the missing
links idempotently and brings every declared link up (link creation
is an rtnetlink operation, so it takes a same-namespace
`Connection<Route>`; a WireGuard link is useless down, and a route via
the tunnel is `ENETDOWN` until it is up — #329). The
`facade::apply::wireguard*` helpers wire both together, so a bare
`WireguardConfig` applies end-to-end:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::genl::wireguard::WireguardConfig;

let cfg = WireguardConfig::new().device("wg0", |d| d.listen_port(51820));
nlink::facade::apply::wireguard(&cfg).await?;   // creates wg0 if absent
# Ok(())
# }
```

## Error Handling

```rust,no_run
# async fn example() -> nlink::Result<()> {
use nlink::TcHandle;
use nlink::netlink::{Connection, Route, Error, ValidationErrorInfo};
use nlink::netlink::tc::NetemConfig;
use std::time::Duration;

let conn = Connection::<Route>::new()?;

// Check error types for recovery logic
match conn.del_qdisc("eth0", TcHandle::ROOT).await {
    Ok(()) => println!("Qdisc deleted"),
    Err(e) if e.is_not_found() => println!("No qdisc to delete"),
    Err(e) if e.is_permission_denied() => println!("Need root privileges"),
    Err(e) if e.is_busy() => println!("Device is busy"),
    Err(e) => return Err(e),
}

// Typed error variants for common not-found cases
// del_link/set_link_up/down promote ENOENT to a not-found error of the link,
// change_qdisc/del_qdisc to one of the qdisc: `err.object()` says which
let netem = NetemConfig::new().delay(Duration::from_millis(50)).build();
match conn.change_qdisc("eth0", TcHandle::ROOT, netem.clone()).await {
    Ok(()) => {}
    Err(e) if e.is_not_found() => {
        // Qdisc doesn't exist yet — add instead of change
        conn.add_qdisc("eth0", netem).await?;
    }
    Err(e) => return Err(e),
}

// Errors carry what was being done: err.context(), and in Display
// e.g., "add_link(veth0, kind=veth): File exists (errno 17)"

// Interface name validation catches bad names early
// e.g., names > 15 chars, containing '/' or whitespace
// Returns an ErrorDetail::Interface error before sending to kernel

// Automatic error conversion from util types
use nlink::util::parse::get_rate;
let rate = get_rate("1mbit")?;  // ParseError converts to Error automatically

// Structured validation errors
let err = Error::validation(vec![
    ValidationErrorInfo::new("name", "cannot be empty"),
    ValidationErrorInfo::new("vlan_id", "must be 1-4094"),
]);
# Ok(())
# }
```

## Declarative Network Configuration

Infrastructure-as-code approach for network state management. You
describe the *desired* state; `diff` computes the delta against the
live kernel and `apply` reconciles it idempotently (re-applying the
same config is a no-op).

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::config::{NetworkConfig, ApplyOptions};

let conn = Connection::<Route>::new()?;

// Describe the desired state with the typed builders…
let desired = NetworkConfig::new()
    .link("br0", |l| l.bridge().up())
    .link("veth0", |l| l.veth("veth1").master("br0"))
    .address("br0", "10.0.0.1/24")?
    .route("10.1.0.0/16", |r| r.via("10.0.0.254").dev("br0"))?;

// Diff against the live kernel state (async — reads current links,
// addresses, routes, qdiscs and computes the minimal change set).
let diff = desired.diff(&conn).await?;
println!("{} change(s) pending", diff.change_count());

// Preview without touching the kernel, then apply for real.
desired
    .apply_with_options(&conn, ApplyOptions::default().with_dry_run(true))
    .await?;
let result = desired.apply(&conn).await?;
println!("applied {} change(s)", result.changes_made);
# Ok(())
# }
```

With the `serde` feature, the *same typed config* round-trips through
JSON/YAML — and it validates as it parses, so a bad address, prefix,
gateway, or MAC is a deserialize error rather than a silently-wrong
config. Addresses and routes use CIDR strings (`default` for the
default route); MACs use `aa:bb:cc:dd:ee:ff`:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::config::NetworkConfig;
let desired = NetworkConfig::from_json_str(r#"{
    "links": [
        { "name": "br0", "link-type": "bridge", "state": "up" },
        { "name": "veth0", "link-type": { "veth": { "peer": "veth1" } } }
    ],
    "addresses": [ { "dev": "br0", "address": "10.0.0.1/24" } ],
    "routes":    [ { "destination": "10.1.0.0/16", "gateway": "10.0.0.254", "dev": "br0" } ]
}"#)?;

// YAML works too, through any serde YAML crate (the Deserialize impl is
// format-agnostic), e.g. serde_norway:
// let desired: NetworkConfig = serde_norway::from_str(yaml)?;

let json = desired.to_json_string_pretty()?;
# Ok(())
# }
```

A declared route carries what `ip route` sets on one: the source, the
scope, `onlink`, the metrics `mtu`, `advmss`, `window`, `initcwnd`,
`initrwnd` and `hoplimit`, and since 0.34 the locks on them, the congestion
control, an IPv4 route's TOS and realms and an IPv6 route's expiry. A
replace drops what it is not sent, so an attribute left out is one the
route does not have. The TOS is part of the route's key: a route with one
is declared next to the route with none.

```rust,no_run
# fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::config::NetworkConfig;
let desired = NetworkConfig::new()
    // ip route add 10.1.0.0/16 via 10.0.0.254 realm 10 mtu lock 1400 congctl bbr
    .route("10.1.0.0/16", |r| r.via("10.0.0.254").realm(10).mtu(1400).lock_mtu().congctl("bbr"))?
    // The same destination for one TOS, through another gateway.
    .route("10.1.0.0/16", |r| r.via("10.0.0.253").tos(0x10))?
    // Installed for ten minutes; the diff compares whether it expires, not when.
    .route("fd00:1::/64", |r| r.dev("br0").expires(600))?;
# let _ = desired;
# Ok(())
# }
```

### Purge — full reconcile (opt-in)

By default `diff`/`apply` only ever *add* state: a kernel resource you
stop declaring is left in place. Opt into a full reconcile — removing
undeclared resources — with `PlanOptions::purge` (or
`ApplyOptions::with_purge`):

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::config::{ApplyOptions, NetworkConfig};
# let conn = nlink::Connection::<nlink::Route>::new()?;
# let desired = NetworkConfig::new();
use nlink::netlink::config::PlanOptions;

// See exactly what would be removed before applying.
let diff = desired
    .diff_with_options(&conn, PlanOptions::default().purge(true))
    .await?;
println!("{diff}");   // `-` lines list addresses/routes to be removed

// Apply the additions AND the removals.
desired
    .apply_with_options(&conn, ApplyOptions::default().with_purge(true))
    .await?;
# Ok(())
# }
```

Purge is conservatively fenced so a reconcile can't strip
kernel-managed state:

- **Addresses:** only **global-scope, permanent** addresses on the
  interfaces the config declares (as a link or by an address), plus any
  named with `PlanOptions::purge_address_devs`. IPv6 link-local,
  loopback, any non-universe scope, and addresses the kernel will expire
  (SLAAC, temporary, a DHCP lease) are never removed.
- **Routes:** only **`static`/`boot`-protocol routes**
  (unicast/blackhole/unreachable/prohibit), in the main table, the
  tables declared routes name, and any named with
  `PlanOptions::purge_tables`. Kernel-derived, RA, DHCP, and redirect
  routes, the auto-added connected route, and every other table are left
  untouched.
- **Links and qdiscs are never purged** — deleting an interface is too
  blunt for a declarative reconcile; use the imperative `del_link` /
  `del_qdisc` when you mean it.
- **Rules:** every policy rule with the config's route protocol that no
  declared rule equals. A declared rule carries that protocol (`boot` by
  default), and `ip rule add` leaves it `unspec`, so an identical rule
  another tool made is left alone.
- **Neighbours, FDB entries and nexthop objects are never purged:** a
  permanent ARP entry or a static FDB entry is as likely another tool's
  as stale. One declared with `NetworkConfig::neighbour`, `fdb` or
  `nexthop` goes when it leaves the config, through
  `PlanOptions::previous`. A declared nexthop carries the config's route
  protocol, and only one with it is the config's: a nexthop id another
  tool holds is refused, not replaced.

Inspect the diff first (`addresses_to_remove` / `routes_to_remove`, or
the `Display` output) — purge is reachable only through the explicit
`*_with_*` entry points, never the plain `diff`/`apply`.

### TC trees

A device's root and ingress qdiscs are declared with `qdisc`; what hangs
under them — HTB, HFSC, DRR or QFQ classes, the leaf qdisc in a class,
filters with their actions, and the redirect of everything a device
receives to an IFB — is declared with `tc`. The tree is owned: under a qdisc it declares classes
for, and at a parent it hangs filters off, what it does not declare is
removed. A link recreated for a kind change gets its tree back.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# let conn = nlink::Connection::<nlink::Route>::new()?;
use nlink::{EthProto, FilterPriority, Rate, TcHandle};
use nlink::netlink::config::NetworkConfig;
use nlink::netlink::filter::FlowerFilter;
use nlink::netlink::tc::{FqCodelConfig, HtbClassConfig};

let desired = NetworkConfig::new()
    .link("ifb0", |l| l.ifb().up())
    .qdisc("ifb0", |q| q.tbf(Rate::mbit(20), nlink::Bytes::kib(32)).limit_bytes(nlink::Bytes::kib(64)))
    .qdisc("eth0", |q| q.htb().default_class(0x20))
    .qdisc("eth0", |q| q.ingress())
    .tc("eth0", |t| {
        t.class(TcHandle::major_only(1), TcHandle::new(1, 1), HtbClassConfig::new(Rate::mbit(100)))
            .class(TcHandle::new(1, 1), TcHandle::new(1, 0x10), HtbClassConfig::new(Rate::mbit(60)))
            .class(TcHandle::new(1, 1), TcHandle::new(1, 0x20), HtbClassConfig::new(Rate::mbit(40)))
            .leaf(TcHandle::new(1, 0x10), TcHandle::major_only(0x10), FqCodelConfig::new())
            .filter(
                TcHandle::major_only(1),
                FilterPriority::new(1),
                EthProto::IP,
                FlowerFilter::new().ip_proto_tcp().dst_port(22).classid(TcHandle::new(1, 0x10)),
            )
            // Inbound traffic, shaped by ifb0's root.
            .redirect_ingress_to("ifb0")
    });
desired.apply(&conn).await?;
# Ok(())
# }
```

Trees are not in the JSON/YAML form yet: a filter's actions have no
document shape.

### JSON Schema (feature `schemars`)

Generate a JSON Schema (draft 7) for the config format so editors and
CI can validate config files. The schema follows the human-facing JSON
shape — CIDR strings for addresses/routes, `aa:bb:..` for MACs — not
the in-memory types:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
// Write the schema next to your config so VS Code's `json.schemas` /
// `yaml.schemas` (or a CI validator) picks it up.
std::fs::write(
    "network-config.schema.json",
    nlink::netlink::config::NetworkConfig::json_schema(),
)?;
# Ok(())
# }
```

`json_schema_value()` returns the `schemars::schema::RootSchema` if you
want to inspect or merge it rather than emit text.

### The Stack facade — all three layers in one bundle

`nlink::facade::Stack` bundles `NetworkConfig` + `NftablesConfig` +
`WireguardConfig`. `plan_in` diffs every set layer once and returns a
`StackPlan` — printable as the dry run, serializable — and
`StackPlan::apply` applies exactly that plan in dependency order:
WireGuard links → network → firewall → WireGuard keys and peers (#519).
The links are bootstrapped (created and brought up) *first*, so the
network layer can address the tunnel and route via a peer's tunnel
address (#330); a layer planned before one of them existed is planned
again once it does. The plan takes `PlanOptions` (purge, `previous`,
recreate policy, ownership), the apply `ExecOptions` (dry run,
continue on error, verify — which plans every layer again afterwards).
`apply_reconcile_in` plans and applies again when a concurrent change
interferes. `apply_in` / `plan_in` take a `NamespaceSpec` (named /
path / PID — container support, #169).

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::config::NetworkConfig;
# use nlink::netlink::nftables::config::NftablesConfig;
# use nlink::netlink::genl::wireguard::WireguardConfig;
# let (net_cfg, fw_cfg, wg_cfg) = (NetworkConfig::new(), NftablesConfig::new(), WireguardConfig::new());
# let container_pid = 1234;
use nlink::ExecOptions;
use nlink::facade::Stack;
use nlink::netlink::NamespaceSpec;
use nlink::netlink::config::{ApplyOptions, PlanOptions};

let stack = Stack::new()
    .network(net_cfg)
    .nftables(fw_cfg)
    .wireguard(wg_cfg);

let ns = NamespaceSpec::Named("lab");
let plan = stack.plan_in(ns.clone(), PlanOptions::default().purge(true)).await?;
println!("{plan}");                                // the dry run
let report = plan.apply(ns, ExecOptions::new().with_verify(true)).await?;

let report = stack.apply().await?;                 // host netns, plan + apply
let report = stack.apply_in(NamespaceSpec::Pid(container_pid)).await?;
assert!(stack.apply().await?.is_noop());           // converged
let report = stack                                 // reconcile: purge what left the config
    .apply_in_with(NamespaceSpec::Named("lab"), ApplyOptions::default().with_purge(true))
    .await?;
# Ok(())
# }
```

Runnable demo: `cargo run -p nlink --example config_stack`
(diff-only unprivileged; `--apply` under root).

## Rate Limiting DSL

High-level rate limiting with minimal configuration:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::{Bytes, Rate, netlink::{Connection, Route}};
use nlink::netlink::ratelimit::{RateLimiter, PerHostLimiter};
use std::time::Duration;

let conn = Connection::<Route>::new()?;

// Simple interface-level rate limiting (typed Rate / Bytes)
RateLimiter::new("eth0")
    .egress(Rate::mbit(100))
    .ingress(Rate::mbit(50))
    .burst_size(Bytes::kib(256))
    .apply(&conn).await?;

// Per-IP rate limiting
PerHostLimiter::new("eth0", Rate::mbit(10))      // default for unmatched
    .limit_ip("192.168.1.100".parse()?, Rate::mbit(100))
    .limit_subnet("10.0.0.0/8", Rate::mbit(50))?
    .apply(&conn).await?;
# Ok(())
# }
```

Both limiters also expose `reconcile()` / `reconcile_dry_run()` /
`reconcile_with_options()` (`RateLimiter` since 0.24, #169):
idempotent convergence that dumps the live TC tree and mutates only
drift — a second call with no changes makes **zero** kernel calls,
unlike `apply()`, which destructively rebuilds the tree.

## Network Diagnostics

`Diagnostics` combines links, TC, routes and addresses into actionable
findings. It reads netlink only: it does not probe the network.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::diagnostics::Diagnostics;
use tokio_stream::StreamExt;

let diag = Diagnostics::new(Connection::<Route>::new()?);

// Full scan: every interface, its qdiscs, the routes.
let report = diag.scan().await?;
for issue in &report.issues {
    println!("[{:?}] {}: {}", issue.severity, issue.category, issue.message);
}

// One interface
let eth0 = diag.scan_interface("eth0").await?;
println!("eth0: {} bit/s, {} drops", eth0.rates.tx_bps(), eth0.stats.tx_dropped());

// Is there a route to a destination, and is its path healthy?
let report = diag.check_connectivity("8.8.8.8".parse()?).await?;
for issue in &report.issues {
    println!("  - {}", issue.message);
}

// The worst drop point on the host
if let Some(bottleneck) = diag.find_bottleneck().await? {
    println!("Bottleneck: {} ({:.2}% drops)", bottleneck.location, bottleneck.drop_rate * 100.0);
    println!("  Recommendation: {}", bottleneck.recommendation);
}

// Or watch for issues as they appear
let mut issues = diag.watch().await?;
while let Some(issue) = issues.next().await {
    let issue = issue?;
    println!("[{:?}] {}", issue.severity, issue.message);
}
# Ok(())
# }
```

## Socket Diagnostics (feature `sockdiag`)

Query kernel socket state via `NETLINK_SOCK_DIAG` — the foundation
for `ss`-style tooling and unprivileged bandwidth observability.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, SockDiag};
use nlink::sockdiag::{FilterExpr, SocketFilter};

let conn = Connection::<SockDiag>::new()?;

// Simple typed filters
let listeners = conn
    .query(&SocketFilter::tcp().listening().build())
    .await?;

// ss-style expressions run KERNEL-SIDE (0.24, #163): ports and
// addresses compile to an INET_DIAG_REQ_BYTECODE program, `state`
// predicates hoist into the request header, and a client-side
// backstop applies automatically when the lowering is inexact.
let expr = FilterExpr::parse("( sport = :80 or sport = :443 ) and state established")
    .map_err(nlink::Error::invalid_message)?;
let busy = conn
    .query(&SocketFilter::tcp().with_tcp_info().filter_expr(expr).build())
    .await?;

// Congestion-control internals (0.24, #163): with_cc_info() yields
// typed BBR/DCTCP/vegas structs on `InetSocket::cc_info`.
let with_cc = conn
    .query(&SocketFilter::tcp().with_congestion().with_cc_info().build())
    .await?;
# Ok(())
# }
```

### Socket → process / cgroup attribution (0.24, #162)

sock_diag deliberately reports no PID. `SocketOwnerMap` is the
amortized `/proc/<pid>/fd` → `socket:[inode]` scan (with a
PID-reuse-safe `(pid, start_time)` identity); `CgroupPathMap`
inverts the kernel's cgroup-v2 ID to its cgroupfs path:

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::{Connection, SockDiag};
# use nlink::sockdiag::SocketFilter;
# let conn = Connection::<SockDiag>::new()?;
# let listeners = conn.query(&SocketFilter::tcp().listening().build()).await?;
use nlink::sockdiag::{CgroupPathMap, SocketOwnerMap};

let owners = SocketOwnerMap::scan();   // one /proc walk per poll cycle
let cgroups = CgroupPathMap::scan();   // usually once at startup
for s in listeners.iter().filter_map(|s| s.as_inet()) {
    for p in owners.resolve(s.inode) {
        println!("{}:{} → {} (pid {})", s.local.ip(), s.local.port(), p.comm, p.pid);
    }
    if let Some(path) = s.cgroup_id.and_then(|id| cgroups.resolve_relative(id)) {
        println!("  unit: {}", path.display());
    }
}
# Ok(())
# }
```

### Per-socket TCP byte rates (0.24, #171)

`SocketRateTracker` turns consecutive dumps into cookie-keyed
goodput deltas. TCP only — UDP diag has no cumulative byte counters
(architectural; see the `nlink::sockdiag` module docs for the full
constraint list):

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
# use nlink::netlink::{Connection, SockDiag};
# use nlink::sockdiag::SocketFilter;
# let conn = Connection::<SockDiag>::new()?;
use std::time::Instant;
use nlink::sockdiag::SocketRateTracker;

let mut tracker = SocketRateTracker::new();
// each poll tick:
let snapshot = conn.query(&SocketFilter::tcp().with_tcp_info().build()).await?;
let inet: Vec<_> = snapshot.iter().filter_map(|s| s.as_inet()).collect();
for rate in tracker.ingest(inet.iter().copied(), Instant::now()) {
    println!("cookie {:#x}: tx {} B/s rx {} B/s retrans {:.2}%",
        rate.cookie, rate.tx_goodput_bps, rate.rx_goodput_bps,
        rate.retrans_ratio * 100.0);
}
# Ok(())
# }
```

End-to-end walkthrough:
[`docs/recipes/per-process-bandwidth.md`](recipes/per-process-bandwidth.md);
runnable examples under `crates/nlink/examples/sockdiag/`
(`rate_top`, `filter_expr`, `socket_owners`, …).

## TC Classes and Filters

### HTB Class Configuration

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::{Rate, TcHandle, netlink::{Connection, Route}};
use nlink::netlink::tc::{HtbQdiscConfig, HtbClassConfig};

let conn = Connection::<Route>::new()?;

// Add HTB qdisc
let htb = HtbQdiscConfig::new().default_class(0x30).build();
conn.add_qdisc_full("eth0", TcHandle::ROOT, Some(TcHandle::major_only(1)), htb).await?;

// Add root class (total bandwidth)
conn.add_class("eth0", TcHandle::major_only(1), TcHandle::new(1, 1),
    HtbClassConfig::new(Rate::gbit(1))
        .ceil(Rate::gbit(1))
        .build()
).await?;

// Add child classes with priorities
conn.add_class("eth0", TcHandle::new(1, 1), TcHandle::new(1, 0x10),
    HtbClassConfig::new(Rate::mbit(100))
        .ceil(Rate::mbit(500))
        .prio(1)  // High priority
        .build()
).await?;

conn.add_class("eth0", TcHandle::new(1, 1), TcHandle::new(1, 0x20),
    HtbClassConfig::new(Rate::mbit(50))
        .ceil(Rate::mbit(200))
        .prio(2)  // Lower priority
        .build()
).await?;
# Ok(())
# }
```

### TC Filters

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::TcHandle;
use nlink::netlink::{Connection, Route};
use nlink::netlink::filter::{U32Filter, FlowerFilter, MatchallFilter};
use nlink::netlink::action::{ActionList, MirredAction, PoliceAction};
use std::net::Ipv4Addr;

let conn = Connection::<Route>::new()?;

// U32 filter to match destination port
let filter = U32Filter::new()
    .classid(TcHandle::new(1, 0x10))
    .match_dst_port(80)
    .build();
conn.add_filter("eth0", TcHandle::major_only(1), filter).await?;

// Flower filter for TCP traffic to subnet (the IPv4 address implies the
// IPv4 ethertype flower needs before it reads ip_proto)
let filter = FlowerFilter::new()
    .classid(TcHandle::new(1, 0x20))
    .ip_proto_tcp()
    .dst_ipv4(Ipv4Addr::new(10, 0, 0, 0), 8)
    .build();
conn.add_filter("eth0", TcHandle::major_only(1), filter).await?;

// Filter with police action (rate limit)
let police = PoliceAction::new()
    .rate(nlink::Rate::mbit(8))
    .burst(nlink::Bytes::new(10000))
    .exceed_drop()
    .build();

let filter = MatchallFilter::new()
    .actions(ActionList::new().with(police))
    .build();
conn.add_filter("eth0", TcHandle::INGRESS, filter).await?;

// Mirror HTTPS to another interface. Actions name devices by ifindex,
// resolved through the connection, so they are right in any namespace.
let eth1 = conn.get_link_by_name("eth1").await?.ok_or("no eth1")?.ifindex();
let filter = FlowerFilter::new()
    .ipv4()
    .ip_proto_tcp()
    .dst_port(443)
    .actions(ActionList::new().with(MirredAction::mirror_to_egress(eth1)))
    .build();
conn.add_filter_full("eth0", TcHandle::INGRESS, None, nlink::EthProto::IP, nlink::FilterPriority::new(20), filter)
    .await?;
# Ok(())
# }
```

`MatchallFilter`, `FlowerFilter` (since 0.30, #450) and `FlowFilter` carry
an `ActionList`; a `goto_chain` on the same filter runs after it.

### TC Filter Chains

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::TcHandle;
use nlink::netlink::{Connection, Route};
use nlink::netlink::filter::{FlowerFilter, MatchallFilter};
use nlink::netlink::action::{ActionList, GactAction};
use nlink::netlink::tc::IngressConfig;

let conn = Connection::<Route>::new()?;

// Add ingress qdisc
conn.add_qdisc("eth0", IngressConfig::new()).await?;

// Create filter chains
conn.add_tc_chain("eth0", TcHandle::INGRESS, 0).await?;
conn.add_tc_chain("eth0", TcHandle::INGRESS, 100).await?;

// Add filter in chain 0 that jumps to chain 100 for TCP to port 80
let filter = FlowerFilter::new()
    .chain(0)
    .ipv4()
    .ip_proto_tcp()
    .dst_port(80)
    .goto_chain(100)
    .build();
conn.add_filter("eth0", TcHandle::INGRESS, filter).await?;

// Add filter in chain 100 to drop what arrives there
let filter = MatchallFilter::new()
    .chain(100)
    .actions(ActionList::new().with(GactAction::drop()))
    .build();
conn.add_filter("eth0", TcHandle::INGRESS, filter).await?;

// List chains
for chain in conn.get_tc_chains("eth0", TcHandle::INGRESS).await? {
    println!("Chain: {}", chain);
}
# Ok(())
# }
```

## Bridge FDB and VLAN

### FDB Management

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::fdb::FdbEntryBuilder;
use std::net::Ipv4Addr;

let conn = Connection::<Route>::new()?;

// Query FDB entries
let entries = conn.get_fdb("br0").await?;
for entry in &entries {
    println!("{} vlan={:?} state={:?}", 
        entry.mac_str(), entry.vlan(), entry.state());
}

// Add a static FDB entry: frames for the MAC leave through veth0.
// (`.permanent()`, the default, is a local entry: the bridge's own MAC.)
let mac = FdbEntryBuilder::parse_mac("aa:bb:cc:dd:ee:ff")?;
conn.add_fdb(
    FdbEntryBuilder::new(mac)
        .dev("veth0")
        .master("br0")
        .vlan(100)
        .static_()
).await?;

// VXLAN FDB for remote VTEP, in the device's own table
conn.add_fdb(
    FdbEntryBuilder::new([0x00; 6])  // All-zeros for BUM traffic
        .dev("vxlan0")
        .dst(Ipv4Addr::new(192, 168, 1, 100).into())
        .self_()
).await?;

// Flush dynamic entries (static and permanent ones stay)
conn.flush_fdb("br0").await?;
# Ok(())
# }
```

### VLAN Filtering

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::bridge_vlan::BridgeVlanBuilder;

let conn = Connection::<Route>::new()?;

// Query VLANs on a port
let vlans = conn.get_bridge_vlans("eth0").await?;
for vlan in &vlans {
    println!("VLAN {}: pvid={} untagged={}", 
        vlan.vid(), vlan.flags().pvid, vlan.flags().untagged);
}

// Set native VLAN (PVID + untagged)
conn.set_bridge_pvid("eth0", 100).await?;

// Add tagged VLAN
conn.add_bridge_vlan_tagged("eth0", 200).await?;

// Add VLAN range
conn.add_bridge_vlan_range("eth0", 300, 310).await?;

// Delete VLANs
conn.del_bridge_vlan("eth0", 200).await?;
conn.del_bridge_vlan_range("eth0", 300, 310).await?;
# Ok(())
# }
```

## Nexthop Objects and ECMP

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::nexthop::{NexthopBuilder, NexthopGroupBuilder};
use nlink::netlink::route::Ipv4Route;
use std::net::Ipv4Addr;

let conn = Connection::<Route>::new()?;

// Create individual nexthops
conn.add_nexthop(
    NexthopBuilder::new(1)
        .gateway(Ipv4Addr::new(192, 168, 1, 1).into())
        .dev("eth0")
).await?;

conn.add_nexthop(
    NexthopBuilder::new(2)
        .gateway(Ipv4Addr::new(192, 168, 2, 1).into())
        .dev("eth1")
).await?;

// Create ECMP group with equal weights
conn.add_nexthop_group(
    NexthopGroupBuilder::new(100)
        .member(1, 1)
        .member(2, 1)
).await?;

// Create weighted group (2:1 ratio)
conn.add_nexthop_group(
    NexthopGroupBuilder::new(101)
        .member(1, 2)
        .member(2, 1)
).await?;

// Create resilient group (maintains flow affinity)
conn.add_nexthop_group(
    NexthopGroupBuilder::new(102)
        .resilient()
        .member(1, 1)
        .member(2, 1)
        .buckets(128)
        .idle_timer(120)
).await?;

// Use nexthop group in route
conn.add_route(
    Ipv4Route::new(Ipv4Addr::new(10, 0, 0, 0), 8)
        .nexthop_group(100)
).await?;

// Query nexthops
for nh in conn.get_nexthops().await? {
    if nh.is_group() {
        println!("Group {}: {:?}", nh.id(), nh.group());
    } else {
        println!("NH {}: gateway={:?}", nh.id(), nh.gateway());
    }
}
# Ok(())
# }
```

## MPLS Routes

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::mpls::{MplsEncap, MplsRouteBuilder};
use nlink::netlink::route::Ipv4Route;
use std::net::Ipv4Addr;

let conn = Connection::<Route>::new()?;

// IP route with MPLS encapsulation (push label)
conn.add_route(
    Ipv4Route::new(Ipv4Addr::new(10, 0, 0, 0), 8)
        .gateway(Ipv4Addr::new(192, 168, 1, 1))
        .dev("eth0")
        .mpls_encap(MplsEncap::new().label(100))
).await?;

// Push label stack (outer to inner)
conn.add_route(
    Ipv4Route::new(Ipv4Addr::new(10, 1, 0, 0), 16)
        .gateway(Ipv4Addr::new(192, 168, 1, 1))
        .mpls_encap(MplsEncap::new().labels(&[100, 200, 300]).ttl(64))
).await?;

// MPLS pop route (at egress PE)
conn.add_mpls_route(
    MplsRouteBuilder::pop(100)
        .dev("eth0")
).await?;

// MPLS swap route (at transit LSR)
conn.add_mpls_route(
    MplsRouteBuilder::swap(100, 200)
        .via("192.168.2.1".parse()?)
        .dev("eth1")
).await?;

// Query MPLS routes
for route in conn.get_mpls_routes().await? {
    println!("Label {}: {:?}", route.label().0, route.action());
}
# Ok(())
# }
```

## SRv6 Segment Routing

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Route};
use nlink::netlink::srv6::{Srv6Encap, Srv6LocalBuilder};
use nlink::netlink::route::{Ipv4Route, Ipv6Route};
use std::net::{Ipv4Addr, Ipv6Addr};

let conn = Connection::<Route>::new()?;

// IPv4 route with SRv6 encapsulation
conn.add_route(
    Ipv4Route::new(Ipv4Addr::new(10, 0, 0, 0), 8)
        .dev("eth0")
        .srv6_encap(
            Srv6Encap::encap()
                .segment("fc00:1::1".parse()?)
        )
).await?;

// SRv6 with segment list
conn.add_route(
    Ipv4Route::new(Ipv4Addr::new(10, 1, 0, 0), 16)
        .dev("eth0")
        .srv6_encap(
            Srv6Encap::encap()
                .segments(&[
                    "fc00:1::1".parse()?,
                    "fc00:2::1".parse()?,
                ])
        )
).await?;

// SRv6 End local SID (simple transit)
conn.add_srv6_local(
    Srv6LocalBuilder::end("fc00:1::1".parse()?)
        .dev("eth0")
).await?;

// SRv6 End.DT4 (decap and lookup in VRF)
conn.add_srv6_local(
    Srv6LocalBuilder::end_dt4("fc00:1::100".parse()?, 100)
        .dev("eth0")
).await?;
# Ok(())
# }
```

## MACsec Configuration

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Macsec};
use nlink::netlink::genl::macsec::MacsecSaBuilder;

let conn = Connection::<Macsec>::new_async().await?;

// Get device information (name resolved via netlink)
let device = conn.get_device("macsec0").await?;
println!("SCI: {:016x}, cipher: {:?}", device.sci, device.cipher);

// Add TX SA. The kernel refuses an SA without a key id.
let key = [0u8; 16]; // 128-bit key
conn.add_tx_sa("macsec0",
    MacsecSaBuilder::new(0, &key)
        .key_id([1; 16])
        .packet_number(1)
        .active(true)
).await?;

// Add RX SC and SA for a peer
let peer_sci = 0x001122334455_0001u64;
conn.add_rx_sc("macsec0", peer_sci).await?;
conn.add_rx_sa("macsec0", peer_sci,
    MacsecSaBuilder::new(0, &key)
        .key_id([2; 16])
        .packet_number(1)
        .active(true)
).await?;
# Ok(())
# }
```

Extended packet numbering (XPN, 64-bit packet numbers) is a cipher suite,
chosen when the link is created: the kernel will not change it later. Each
SA of such a link carries its SSCI and salt, and its packet number goes as
64 bits whatever its value; one above `u32::MAX` without `xpn` is refused
before anything is sent.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Macsec, Route};
use nlink::netlink::genl::macsec::{MacsecCipherSuite, MacsecSaBuilder};
use nlink::netlink::link::MacsecLink;

let route = Connection::<Route>::new()?;
route.add_link(
    MacsecLink::new("macsec1", "eth0").cipher_suite(MacsecCipherSuite::GcmAesXpn128),
).await?;

let conn = Connection::<Macsec>::new_async().await?;
let key = [0u8; 16];
let salt = [0x5a; 12];
conn.add_tx_sa("macsec1",
    MacsecSaBuilder::new(0, &key)
        .key_id([1; 16])
        .xpn(1, salt)          // SSCI 1
        .packet_number(1 << 40)
        .active(true)
).await?;
let sa = &conn.get_device("macsec1").await?.tx_sc.unwrap().sas[0];
assert_eq!(sa.ssci, Some(1));
# Ok(())
# }
```

## MPTCP Path Manager

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use nlink::netlink::{Connection, Mptcp, Route};
use nlink::netlink::genl::mptcp::{MptcpEndpointBuilder, MptcpLimits};

let conn = Connection::<Mptcp>::new_async().await?;
// Endpoints name their device by ifindex, resolved in the same namespace.
let route = Connection::<Route>::new()?;
let eth1 = route.get_link_by_name("eth1").await?.ok_or("no eth1")?.ifindex();
let wlan0 = route.get_link_by_name("wlan0").await?.ok_or("no wlan0")?.ifindex();

// List endpoints
for ep in conn.get_endpoints().await? {
    println!("Endpoint {}: {} flags={:?}", ep.id, ep.address, ep.flags);
}

// Add endpoint for second interface
conn.add_endpoint(
    MptcpEndpointBuilder::new("192.168.2.1".parse()?)
        .id(1)
        .ifindex(eth1)
        .subflow()
        .signal()
).await?;

// Add backup endpoint
conn.add_endpoint(
    MptcpEndpointBuilder::new("10.0.0.1".parse()?)
        .id(2)
        .ifindex(wlan0)
        .backup()
        .signal()
).await?;

// Set connection limits
conn.set_limits(
    MptcpLimits::new()
        .subflows(4)
        .add_addr_accepted(4)
).await?;
# Ok(())
# }
```

The path manager's events come on their own connection (#1011): connections
created, established and closed, addresses announced and removed, subflows
opened and closed. A userspace path manager (`net.mptcp.pm_type = 1`) takes
the token from them:

```rust,no_run
# async fn example() -> nlink::Result<()> {
use nlink::netlink::genl::mptcp::{MptcpAnnounceBuilder, MptcpEvent};
use nlink::netlink::{Connection, Mptcp};
use tokio_stream::StreamExt;

let watcher = Connection::<Mptcp>::new_async().await?;
watcher.subscribe()?;
let pm = Connection::<Mptcp>::new_async().await?;
let mut events = watcher.events().await;
while let Some(event) = events.next().await {
    if let MptcpEvent::Established(c) = event? {
        pm.announce_addr(MptcpAnnounceBuilder::new(c.token).addr_id(2).address(std::net::IpAddr::from([10, 0, 0, 2])))
            .await?;
    }
}
# Ok(())
# }
```

## Module Reference

| Module | Description |
|--------|-------------|
| `nlink::netlink` | Core netlink: Connection, EventStream, namespace, TC |
| `nlink::netlink::config` | Declarative network configuration (diff/apply/reconcile + opt-in purge) |
| `nlink::netlink::reflector` | `Store<K,V>` watch-cache + `ReflectExt::reflect` over resync event streams |
| `nlink::netlink::ratelimit` | Rate limiting DSL |
| `nlink::netlink::diagnostics` | Network diagnostics (interface/TC/route scan, connectivity, bottleneck, issue stream) |
| `nlink::netlink::tc` | TC builders (netem, htb, fq_codel, etc.) |
| `nlink::netlink::filter` | TC filter builders (u32, flower, matchall, etc.) |
| `nlink::netlink::action` | TC action builders (gact, mirred, police, etc.) |
| `nlink::netlink::fdb` | Bridge FDB management |
| `nlink::netlink::bridge_vlan` | Bridge VLAN filtering |
| `nlink::netlink::nexthop` | Nexthop objects and ECMP groups |
| `nlink::netlink::mpls` | MPLS routes and encapsulation |
| `nlink::netlink::srv6` | SRv6 segment routing |
| `nlink::netlink::nftables` | nftables firewall: tables, chains, rules, NAT, flowtables; sets (intervals, concatenations, timeouts, dynset), maps and verdict maps, named counters/quotas/limits — imperative and declarative (`NftablesConfig`) |
| `nlink::netlink::genl` | Generic Netlink (WireGuard, MACsec, MPTCP, Ethtool, nl80211 PHY/scan/station/survey, Devlink, DPLL, net_shaper, OpenVPN DCO) |
| `nlink::netlink::xfrm` | XFRM IPsec SA/SP CRUD + monitor (`Connection<Xfrm>: EventSource`) |
| `nlink::util` | Parsing utilities, address helpers, name resolution |
| `nlink::sockdiag` | Socket diagnostics (feature: `sockdiag`): typed queries, kernel-side `FilterExpr` bytecode filtering, `SocketOwnerMap`/`CgroupPathMap` attribution, `SocketRateTracker` TCP goodput, `CcInfo` (BBR/DCTCP/vegas) |
| `nlink::tuntap` | TUN/TAP devices (feature: `tuntap`) |
| `nlink::output` | Output formatting (feature: `output`) |
