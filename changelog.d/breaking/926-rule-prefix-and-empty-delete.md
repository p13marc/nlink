- **A rule address that does not parse is an error, and a rule delete that
  names nothing is refused.** `RuleBuilder::from_prefix` and `to_prefix`
  dropped a string they could not parse (`"10.0.0.0/8"`, a typo), so
  `add_rule` installed `from all` and `del_rule` removed whatever matched
  the rest. `del_rule(RuleBuilder::v4())`, or one whose only selector was
  dropped that way, removed the first rule of the family: `0: from all
  lookup local`. For a caller: `add_rule`, `del_rule` and
  `del_rule_if_exists` (and `RuleBuilder::build` / `build_delete`) now
  return an `InvalidMessage` error for such an address, and a delete with
  no priority, selector, table or action returns one too, as `ip rule del`
  does. `from_addr`, `from_v4`, `from_v6` and their `to_` forms take typed
  addresses (#926).
