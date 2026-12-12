- **`TcpConntrackState` is numbered as the kernel numbers it, and `Listen`
  is gone.** The header defines `TCP_CONNTRACK_SYN_SENT2` as
  `TCP_CONNTRACK_LISTEN`, both 9; nlink had `Listen = 9`, `SynSent2 = 10`
  and `Max`, `Ignore`, `Retrans` and `Unack` each one too high. So
  `add_conntrack` with `.tcp_state(TcpConntrackState::SynSent2)` failed
  with `ERANGE`, and an entry the kernel reported in `SYN_SENT2` (a
  simultaneous open) read back as `Listen`. For a caller: a match arm on
  `TcpConntrackState::Listen` no longer compiles, and what it matched is
  `SynSent2`; the kernel has had no listen state since 2.6.31. The enum is
  `#[repr(u8)]` and in the UAPI audit now, so the numbers are checked
  against the header on every pull request (#973).
