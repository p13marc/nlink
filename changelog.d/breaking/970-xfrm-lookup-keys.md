- **An XFRM SA or policy with a mark or an interface id can be fetched and
  deleted; the lookups take a key.** The kernel finds an SA by its mark as
  well as its destination, SPI and protocol, and a policy by its mark, its
  interface id and its type as well as its selector or index. `get_sa`,
  `del_sa`, `get_sp` and `del_sp` sent none of those, so whatever
  `XfrmSaBuilder::mark`, `XfrmSpBuilder::mark` or `XfrmSpBuilder::if_id`
  had installed answered `None` or `ESRCH`/`ENOENT`, `del_*_if_exists`
  returned `Ok(false)` with it still installed, and only a flush removed
  it. For a caller: the six calls take one argument, an `XfrmSaKey` or an
  `XfrmPolicyKey`. `conn.del_sa(src, dst, spi, proto)` becomes
  `conn.del_sa(XfrmSaKey::new(src, dst, spi, proto))`, with `.mark(v, m)`
  for an SA that has one; `conn.del_sp(sel, dir)` becomes
  `conn.del_sp(XfrmPolicyKey::new(sel, dir))`, with `.mark(v, m)` and
  `.if_id(id)`. `XfrmPolicyKey::by_index` deletes or fetches a policy by
  its index, which nothing could before. `XfrmSaBuilder::key`,
  `XfrmSpBuilder::key`, `SecurityAssociation::key` and
  `SecurityPolicy::key` give the key of what was just described or just
  dumped. `SecurityPolicy` has `policy_type` (main or sub, new
  `XfrmPolicyType`) and is `#[non_exhaustive]` (#970).
