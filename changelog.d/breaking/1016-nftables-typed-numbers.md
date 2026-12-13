- **nftables takes types where it took numbers** (#1016). Each has a `From`
  for the raw value where one must stay expressible.
  - `RejectType` (new, `NFT_REJECT_*`): `Expr::Reject`'s and
    `RuleExpr::Reject`'s `reject_type`, `Reject::With`, and
    `Rule::reject_with(RejectType, u8)`. A reject type the kernel does not
    have reads back as `RuleExpr::Unknown`.
  - `Expr::Tproxy`'s and `RuleExpr::Tproxy`'s `family` is an
    `Option<Family>`: `None` is the 0 an inet table sends for either.
  - `Rule::match_l4proto` and `match_l4proto_not` take
    `impl Into<IpProtocol>`: `IpProtocol::Udp`, or a `u8` as before.
    `IpProtocol` is now also exported from `nftables::types`.
  - `TableFlags` (new, `NFT_TABLE_F_*`): `add_table_with_flags`,
    `add_table_with_comment` and a transaction's `update_table` take
    `impl Into<TableFlags>`, so a `u32` mask still compiles; `Table::flags`,
    `NftTable::flags`, `DeclaredTable::flags()` and
    `Blocked::TableFlags { from, to }` are `TableFlags`.
  - `SetInfo::key_type` is a `SetKeyType` and `data_type` an
    `Option<SetDataType>` (a verdict, a value of a type, or an object of a
    type); `object_type` is gone, folded into `data_type`.
  - `CtHelperObject` and `CtTimeoutObject`: `protocol` is an `IpProtocol`,
    `family` an `Option<Family>`, `new` takes `impl Into<IpProtocol>` and
    `.family(..)` a `Family`. A read-back helper found for both families
    has `Some(Family::Inet)`.
  - `CtTimeoutObject::tcp_timeout(TcpTimeout)` and
    `udp_timeout(UdpTimeout)` read a state's seconds, and
    `TcpTimeout::from_number` / `UdpTimeout::from_number` name a key of
    `timeouts`. In JSON (feature `serde`) a TCP or UDP timeout's keys are
    the states' names (`"established": 3600`, where they were `"3": 3600`),
    `protocol` is `"tcp"` and `family` `"ip"` where they were 6 and 2;
    the same goes for `CtHelperObject`. Table flags serialize as before.
