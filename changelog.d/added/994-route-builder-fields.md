- **A route's TOS, realms, metric locks, congestion control and expiry**
  (#994), on the builders and in a declaration.
  - `Ipv4Route::{tos, realm, realms}` and `Ipv6Route::expires`. A delete
    names the TOS, which is part of an IPv4 route's key.
  - `RouteMetrics::{lock, lock_metric, lock_mtu, congctl}` (`ip route … mtu
    lock 1400 congctl bbr`), with the new `RouteMetric` enum, and the
    setters the public fields never had: `rtt`, `rttvar`, `ssthresh`,
    `cwnd`, `reordering`, `features`.
  - `RouteBuilder::{tos, realm, realm_from, lock, lock_mtu, congctl,
    expires}` in `NetworkConfig`, compared with the kernel, in JSON
    (`"lock": ["mtu"]`) and put back by an undo. The expiry is compared as
    set or not: the kernel counts it down.
  - `RouteMessage::tos()`, and `RouteMessage::expires()` reads the expiry
    where a dump reports it (`RTA_CACHEINFO`). It read `RTA_EXPIRES`, which
    only a request carries, and was `None` for every route.
