- **NFLOG group tuning, and the rest of `netlink_diag`** (#1010).
  `Connection::<Nflog>::bind_group_with(group, &NflogGroupConfig)` sets
  how a group delivers: `queue_threshold` (packets per batch), `timeout`,
  `buffer_size`, `copy_range`, and the flags `sequence`,
  `global_sequence` and `conntrack`. `configure_group` changes a group
  that is bound. Every group used to run on the kernel's defaults, 100
  packets or one second, so a quiet group's packet was a second late.
  `NflogPacket` gains `seq`, `seq_global`, `conntrack` (the packet's
  entry, a `ConntrackEntry`) and `ct_info`. A netlink socket's
  `NetlinkSocket::flags` (`NetlinkSocketFlags`: `CAP_ACK`, `NO_ENOBUFS`,
  `LISTEN_ALL_NSID`, …) is read by default, and `rx_ring` / `tx_ring`
  (`NetlinkRing`) with `NetlinkFilterBuilder::show_rings`.
  `ConntrackEntry`, `ConntrackTuple` and `ConntrackCounters` are
  `PartialEq + Eq`.
