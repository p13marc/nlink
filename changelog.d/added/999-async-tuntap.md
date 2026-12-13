- **`TunTap::into_async()` and `AsyncTunTap`** (#999, feature `tuntap`).
  A TUN/TAP device could only be read and written with blocking `File`
  calls, in a crate that is otherwise tokio-native. `into_async()` makes
  the descriptor non-blocking and registers it with the runtime
  (`AsyncFd::register`); `AsyncTunTap::recv(&self, &mut [u8])` and
  `send(&self, &[u8])` read and write one packet each, and the type
  implements `AsyncRead` and `AsyncWrite` with the same packet
  boundaries. `into_blocking()` gives the `TunTap` back.
