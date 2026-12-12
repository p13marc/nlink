- **A `LogExpr` with options of both kinds is refused.** A `log` goes to
  syslog, with a level and flags, or to an `nflog` group, with a snaplen and
  a queue threshold, and the encoder wrote one kind's attributes: the
  others were dropped without a word. `LogExpr::new().snaplen(64)
  .queue_threshold(10)`, the group forgotten, installed as a bare `log` to
  syslog; `.group(2).level(LogLevel::Info)` as `log group 2`. And the diff
  agreed, since both sides lowered the same way. For a caller: a rule
  whose `LogExpr` has a group with a level or flags, or a snaplen or queue
  threshold with no group, now fails when it is lowered (`add_rule`, a
  transaction's commit, `NftablesConfig::validate` and `diff`), with a
  message that says which option does not belong. Nothing is sent. Remove
  the option, or add the `.group(..)` it needs (#988).
