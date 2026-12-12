- **A priority's name is the number nft gives it in the table's family.**
  `Priority::Filter`, `DstNat` and `SrcNat` were 0, -100 and 100 in every
  family. In a bridge table nft's `filter` is -200, `dstnat` -300 and
  `srcnat` 300, so a bridge chain declared `Priority::Filter` ran after the
  chains nft calls `filter`, and `nft list` showed it as `priority 0`.
  `Priority::number(family)` is the number, `Priority::named(n, family)`
  the name read back; `to_i32` and `from_i32` stay the ip numbers. **A
  bridge base chain an older nlink installed by name is recreated at its
  new priority by the next apply**; declare `Priority::Custom(0)` to keep
  it where it is (#989).
- **An nftables resync snapshot carries set elements as live events do.**
  `nftables_snapshot`, and so the `Resynced` events of a resync stream,
  paired an interval set's elements into ranges and put mark keys in host
  order, as `list_set_elements` does. A live `NewSetElements` or
  `DelSetElements` has them as the kernel sends them, a start element and
  an end-plus-one flagged `is_interval_end()`, keys in network order, so a
  mirror could not match one against the other. The snapshot now has the
  wire elements too (#989).
- **Four things the kernel could never take are refused before they are
  sent**, where they were sent as something else or panicked:
  `QueueExpr::range(0, 65535)` (65536 queues do not fit the 16-bit count,
  which wrapped: a debug build panicked, a release build installed `queue
  num 0`); a raw `NatExpr` whose family is not ip or ip6 (a `debug_assert`
  panicked in `add_rule` and in a diff); a raw `socket cgroupv2`, which
  the kernel refuses without the level `Expr::Socket` does not carry; and
  a set's `gc_interval` over 49 days 17 hours, which was sent as that
  maximum and then never matched its declaration (#989).
