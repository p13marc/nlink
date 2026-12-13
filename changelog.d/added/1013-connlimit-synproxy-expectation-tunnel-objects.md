- **Connection limit, synproxy, ct expectation and tunnel objects** (#1013).
  Every `NFT_OBJECT_*` the kernel had at 6.12 is now an `ObjectType`, and
  the four that read as `ObjectState::Other`, and so could not even be
  deleted through nlink, are typed, created, read back, declared and
  deleted:
  - `ConnlimitObject` (`count`, `over`) and `Rule::connlimit_named`: the
    `ct count` statement as an object, one count for every rule that names
    it. Only in an ip, ip6 or inet table.
  - `ObjectConfig::Synproxy(SynproxyExpr)` and `Rule::synproxy_named`
    (`synproxy name "web"`). The kernel changes a synproxy in place, so the
    diff updates it, as it does a quota, instead of recreating it with its
    rules.
  - `CtExpectObject` (protocol, family, port, timeout, size) and
    `Rule::set_ct_expectation` (`ct expectation set "sip"`). **Its timeout
    is in seconds, unlike nft's:** the kernel multiplies the attribute by
    `HZ`, and nft writes milliseconds, so nft's `timeout 10m` keeps an
    expectation 600000 s. nlink sends the seconds it is given, an object
    nft wrote reads back with the timeout it really has, and nft lists
    nlink's 10 s as `timeout 10ms`. An expectation with no family in an
    inet table, which the kernel refuses with `EAFNOSUPPORT`, is refused
    with a reason.
  - `TunnelObject` (id, outer addresses, flow label, ports, TOS, TTL,
    flags, and VXLAN, ERSPAN or Geneve options) and `Rule::set_tunnel`.
  - `ObjectState::config()` is public: the configuration part of a read-back
    state.

  nft 1.1.3 has no syntax for connection limit and tunnel objects, and
  `nft list` aborts on a table that holds one (`obj_type_name: Assertion …
  failed`).

  None of the four is an `ObjectState::Other` any more. One that a declared
  table holds and the declaration does not have is deleted like any other
  undeclared object (in a shared table, only if nlink created it), where
  the diff reported it as `Blocked::UnmodelledObject`. `IpProtocol` gained
  `From<u8>`, `u8::from`, `Hash` and, with `serde`, `Serialize`.
