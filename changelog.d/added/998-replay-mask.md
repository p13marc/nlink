- **`replay::Mask`: a recording without its keys** (#998, feature
  `replay`). A fixture is every byte a connection sent and received, in
  clear hex, so a recorded WireGuard, XFRM, MACsec or ovpn session had
  its private keys in a file meant to be committed.
  `Recorder::new().mask(mask)` zeroes the payload of each attribute the
  mask names, in what is sent, what is received and the copy of a request
  in an acknowledgement; the fixture notes the spans (`ms` lines, in a
  `nlink-replay v2` file), and a replay zeroes the same bytes of what the
  code sends before comparing, so a test's key need not be the recorded
  one. `Mask::wireguard()`, `Mask::xfrm()`, `Mask::macsec()` and
  `Mask::ovpn()` name those families' key attributes; `Mask::genl(pred)` and
  `Mask::new(header_len, pred)` take a predicate over `AttrAt { message_type,
  header, path }`. `Fixture::masked_bytes()` says how much was zeroed: 0 is
  a mask that matched nothing. The module documentation and the
  `replay-testing` recipe now warn about secrets.
