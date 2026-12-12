- **Five smaller fixes in the core.** `#[derive(GenlMessage)]` accepts an
  `Option<Flags>` field with `bitflags = "u32"`, which did not compile. A
  dispatcher connection whose driver ended, with the runtime of its first
  request or on a receive error, starts another on the next request, which
  used to wait out the operation timeout; and the error that stopped a
  driver reaches later callers with its errno, so `is_permission_denied()`
  and the other predicates answer. `NlMsgHdr::payload_len()` is 0 for a
  header that claims less than its own 16 bytes, where it panicked in debug
  builds and wrapped in release. TUN/TAP owner and group names resolve
  through `getpwnam_r` and `getgrnam_r`: the lookups they replace share one
  buffer between threads (#948).
