- **`sockdiag::NetlinkSocket` and `sockdiag::NetlinkFilter` have new
  fields** (#1010): `flags`, `rx_ring` and `tx_ring` on the socket,
  `show_flags` and `show_rings` on the filter. A struct literal of either
  no longer compiles without them; `..Default::default()` on the filter,
  or `SocketFilter::netlink()`, keeps working.
