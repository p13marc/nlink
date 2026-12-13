- **MPTCP events** (#1011). `Connection::<Mptcp>::subscribe()` joins the
  `mptcp_pm_events` group, and `events()` / `into_events()` yield
  `MptcpEvent`: `Created` and `Established` (`MptcpConnectionInfo`: the
  token, the first subflow's addresses, `server_side`), `Closed`,
  `Announced`, `Removed`, `SubflowEstablished`, `SubflowClosed` and
  `SubflowPriority` (`MptcpSubflowInfo`: addresses, ids, backup, the
  bound interface, the error and reset reason of a close), and
  `ListenerCreated` / `ListenerClosed`. A userspace path manager could
  send `announce_addr`, `del_addr`, `create_subflow` and
  `destroy_subflow`, and had no way to learn the token they take.
