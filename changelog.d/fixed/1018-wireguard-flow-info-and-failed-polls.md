- **WireGuard: an IPv6 endpoint with flow info converges, and a failed
  poll no longer removes every peer.**
  - The kernel keeps the `sockaddr_in6` a peer is first given and dumps it
    back whole. nlink read `sin6_flowinfo` back as 0 and compared it, so a
    declared endpoint with a flow info differed from the kernel on every
    diff and its peer was rewritten on every apply. The flow info is read
    back now (`WgPeer::endpoint` carries it), and the diff compares
    endpoints as the driver does, by address, port and scope: the kernel
    never uses the flow info and does not replace an endpoint by one that
    differs in it alone.
  - `WireguardWatcher::next_events` took any failed poll for the interface
    being gone: it emitted `PeerRemoved` for every peer, and `PeerAdded`
    for each again on the next poll. Only an interface that is gone
    (`ENODEV`, or no longer a WireGuard device) does that now. Any other
    failure is logged, the last snapshot is kept, and the next poll that
    works is compared with it (#1018).
