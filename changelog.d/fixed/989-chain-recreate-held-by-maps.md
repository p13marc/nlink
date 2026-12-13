- **A chain recreate that a map jumps to is refused by name, not with the
  kernel's `EBUSY`** (#989, from #985). Two holders were not seen: the
  anonymous verdict map of a rule nlink did not write (`udp dport vmap
  { 98 : jump svc }`), now a `Blocked::Bound` naming that rule; and a map
  the apply leaves in place, one nobody declared in a shared table or one a
  staying rule keeps, now the new `Blocked::HeldByMap { item, maps }`. Both
  make the apply fail with `is_not_supported()` before anything is sent.
  To see them, a diff reads the elements of every verdict map in a declared
  table that the config does not manage: one more dump per such map.
