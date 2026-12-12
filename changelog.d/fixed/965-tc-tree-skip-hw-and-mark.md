- **A declared filter with `skip_hw` or `skip_sw`, and a declared u32
  `match_mark`, converge.** The tree's filter comparison was byte for byte,
  and two attributes are not echoed as sent. The flags come back with a
  status bit (`not_in_hw`, `in_hw`), so a flower, matchall or u32 with
  `.skip_hw()` in `NetworkConfig::tc` was deleted and added on every apply.
  And `TCA_U32_MARK` carries the filter's hit counter in its third word, so
  a `match_mark` differed as soon as marked traffic had met it. The flags
  are compared as the two bits a request can set, the mark as its value and
  mask. A declaration that drops `skip_hw` now also takes it off the
  kernel's filter: the flags were not compared at all when the declaration
  had none (#965).
