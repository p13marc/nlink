- **A declared rule with a zero-length prefix converges.** The kernel keeps
  and dumps a rule's source and destination only when the prefix has a
  length, so `rule(100, |r| r.from(Ipv4Addr::UNSPECIFIED, 0).table(100))`,
  or `"from": "::/0"` in JSON, never matched what it read back: every diff
  listed the rule and every apply added another copy of it. The diff reads
  a /0 prefix as no selector and keeps the family it gives the rule, and
  `RuleBuilder` sends no address for one. A `del_rule` whose only selector
  is such a prefix names nothing, and is refused like an empty one (#927).
