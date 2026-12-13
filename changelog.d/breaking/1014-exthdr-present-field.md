- **`Expr::Exthdr` and `RuleExpr::Exthdr` have a `present` field** (#1014).
  It is `NFT_EXTHDR_F_PRESENT`: true when the load reads whether the header
  is there, not its bytes. A literal of either variant names it, `present:
  false` for the old meaning; a pattern without `..` adds it. An `exthdr`
  expression with that flag used to read back as `RuleExpr::Unknown`.
