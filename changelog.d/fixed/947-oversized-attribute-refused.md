- **An attribute too large for `nla_len` is refused, in every build.**
  `MessageBuilder::append_attr` with a payload over 65531 bytes wrote a
  header clamped to 65535 in front of the whole payload, so the kernel read
  the rest as attributes; debug builds panicked in `NlAttr::new` instead.
  The builder now records it as it records an oversized nest
  (`oversized_nest()`), and the send paths, `Batch` included, return an
  `InvalidMessage` error. `NlAttr::new` no longer panics in debug builds
  (#947).
