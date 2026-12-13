- **Header existence matches, a weekly limit, and merged ports** (#1014).
  - `Rule::match_exthdr_exists(op, kind)` and `match_exthdr_missing` are
    nft's `tcp option sack-perm exists`, `exthdr frag missing`, `ip option
    rr exists`, `sctp chunk data exists` and `dccp option 40 exists`: an
    `exthdr` load with `NFT_EXTHDR_F_PRESENT`, now `Expr::Exthdr`'s
    `present`. They read back, print and lift as nft lists them. The
    IPv6 and IPv4 forms carry the `meta nfproto` guard nft writes in an
    inet table.
  - `LimitUnit::Week`: `limit rate 10/week`, which used to read back as a
    raw expression.
  - nlink merges what nft merges: header fields compared with values, side
    by side, while the load fits one 32-bit register. `tcp sport 1 tcp
    dport 2` is one 4-byte load. A `counter` between them or `!=` keeps
    them apart; `ip saddr A ip daddr B` stays two loads, as nft 1.1.3
    writes it too. A rule nft wrote with such a load now prints and lifts
    as one equality per field (`tcp sport 1 tcp dport 2`, not a raw
    payload), and lowers to the same bytes again. A rule an older nlink
    installed as two loads is the same rule to the diff, so upgrading
    replaces nothing.
