- **XFRM SA flags, lifetime limits and extended sequence numbers**
  (#1009). `XfrmSaBuilder::flags(XfrmSaFlags)` (`nopmtudisc`,
  `af-unspec`, …), `extra_flags(XfrmSaExtraFlags)`, `esn(window)`, which
  sets the flag and sends the replay state the kernel requires with it,
  and `byte_limit`, `packet_limit`, `add_expires`, `use_expires` and
  `lifetime(XfrmLifetimeCfg)`. Every SA used to be made with no flag, no
  limit and 32-bit sequence numbers. `SecurityAssociation` gains
  `lifetime`, `add_time`, `use_time`, `replay_esn` (`XfrmReplayEsn`),
  `extra_flags` and `state_flags()`; `XfrmLifetimeCfg::infinite()` is the
  no-limit value.
