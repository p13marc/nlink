- **The fixed-struct parsers read at any address, and return the struct
  by value (#1049).** Every `from_bytes` on a netlink header or fixed
  kernel struct borrowed it out of the buffer with zerocopy's
  `ref_from_prefix`, which fails on a slice not aligned to the struct.
  Given bytes at an odd address (a `replay` fixture, a capture, a slice
  at an odd offset of a larger buffer) an attribute walk read nothing,
  with no error, and `MessageIter` and every message parser failed as
  if the input were truncated. They copy the struct out now, which needs
  no alignment:
  - `from_bytes` returns `Result<Self>` / `Option<Self>` where it
    returned `Result<&Self>` / `Option<&Self>`, on `NlMsgHdr`, `NlAttr`,
    `NlMsgError`, `GenlMsgHdr`, `NfGenMsg` and the `types` structs:
    `IfInfoMsg`, `BridgeVlanInfo`, `BrVlanMsg`, `IfAddrMsg`,
    `IfaCacheinfo`, `RtMsg`, `NdMsg`, `NdaCacheinfo`, `NhMsg`,
    `NexthopGrp`, `FibRuleHdr`, `FibRuleUidRange`, `FibRulePortRange`,
    `TcMsg`, `TcStats`, `htb::TcHtbGlob`, `htb::TcHtbOpt`, `RtGenMsg`,
    `MplsLabelEntry` and `Ipv6SrHdr`;
  - `MessageIter` yields `Result<(NlMsgHdr, &[u8])>`, the header by
    value, where it yielded `&NlMsgHdr`.
