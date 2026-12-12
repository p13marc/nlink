- **Five smaller rtnetlink fixes a caller can see (#936):**
  - `ResilientParams::idle_timer` and `unbalanced_timer` are seconds, as
    documented and as `NexthopGroupBuilder` takes them. They read the
    kernel's USER_HZ ticks: a 120-second timer read 12000. Code that
    divided by 100 itself has to stop.
  - A JSON multipath hop with `"weight": 0` is a validation error ("a next
    hop's weight is 1 to 256, not 0"). It passed, was sent as 1, and never
    matched the read-back, so the route was replaced on every apply. The
    builder's `.weight(0)` is still 1.
  - `FdbEntryBuilder` names the table an entry is in. An entry without
    `.self_()` is sent with `NTF_MASTER`, so `.sticky()`,
    `.extern_learn()` and `.router()` work on a bridge port (they were
    `EOPNOTSUPP`); `.master("br0").self_()` now reaches both the bridge's
    table and the device's own, as `bridge fdb add … master self`, where it
    reached the device's alone. `del_fdb_entry` follows the same rule and
    sends the entry's state, which a device's own table requires.
  - `StatsSnapshot::qdiscs` keeps every qdisc of a multiqueue device. A
    qdisc with no handle (each queue's default under `mq`) is keyed by its
    parent (`1:3`, or `0:3`) instead of by handle 0, where they were all
    one entry; `StatsSnapshot::qdisc_key` gives the key.
  - `RouteMessage::write_to` writes an IPv4 route's IPv6 hop as `RTA_VIA`
    (RFC 5549), as it is read, not as a 16-byte `RTA_GATEWAY`.
