- **A declared u32 filter converges.** A u32 dump lists the hash table the
  kernel makes for a priority (`800:`) before the filter's key node, and
  the TC tree diff compared the declaration with the table. It never
  matched, so the filter was deleted and added again on every apply
  (#952).
