- **`Expr::Socket` and `RuleExpr::Socket` have a `level` field** (#989):
  a `cgroupv2` key's level, sent as `NFTA_SOCKET_LEVEL`; 0 for the other
  keys. A literal of either variant names it; a pattern without `..` adds
  it.
