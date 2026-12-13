`Chain` and `DeclaredChainBuilder` hold a `ChainKind` instead of its loose
parts, and the check for parts that describe no chain is gone (#1056). Only
the setters that #1015 removed could write such parts, so callers see no
change: `base(BaseChain)` already refused every shape the removed check
caught, and the family check stays.
