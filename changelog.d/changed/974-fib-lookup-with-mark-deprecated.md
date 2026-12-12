- **`Connection::<FibLookup>::lookup_with_mark` is deprecated: the mark
  never changed the answer.** `NETLINK_FIB_LOOKUP` reads the one table the
  request names (main, for none) and does not walk the policy rules. With
  a rule `fwmark 0x100 lookup 100`, `ip route get … mark 0x100` answers
  from table 100 and the lookup still answers from main, as `lookup`
  does. Use `lookup_in_table` with the table the rule selects. The docs of
  `FibResultNl::fl_fwmark` and `for_addr_with_mark` say the same (#974).
