- **The items deprecated in 0.33.0 or earlier are removed** (#1015). Most
  were a wrapper over, or an alias of, their replacement; the migration
  guide's table maps every one:
  - the namespace spellings: `namespace::connection_for*`,
    `NamespaceSpec::connection{,_async}`, `Connection::{for_namespace,
    new_in_namespace, new_in_namespace_fd, new_in_namespace_path}`,
    `NetlinkSocket::new_in_namespace_fd`, `ConnectionPool::for_namespace`,
    the facade's `*_in_namespace(&str)` and `*_changes_in_namespace`,
    `Stack::{apply_in_namespace, diff_in_namespace}`, and the
    `namespace_events` module. Use `Connection::new_in{,_async}` and the
    `*_in` forms, which take any `NetnsTarget`.
  - the declarative leftovers: the `DeclaredQdiscType`, `DiffOptions`,
    `StackDiff` and `StackApplyReport` aliases, `ApplyOptions::diff_options`,
    `ConfigDiff::summary` (its text is the diff's `Display`), and
    `Stack::{diff, diff_with, diff_in, diff_in_with}` (use `Stack::plan`
    and `plan_in`).
  - routes, TC and the rest: `Connection::get_timeout` (use
    `operation_timeout`), `Connection::{get_route_v4, get_route_v6}` (use
    `lookup_route`, which returns the not-found error where they returned
    `None`), `Connection::{stream_classes, stream_filters}` (always empty;
    use the `_by_index` forms), `MirredAction::{redirect_by_index,
    mirror_by_index, ingress_redirect_by_index, ingress_mirror_by_index}`
    (use `{redirect,mirror}_to_{egress,ingress}`), and `tc::AtmConfig` and
    `tc::DsmarkConfig`, whose qdiscs Linux 6.8 removed; `nlink-tc` no
    longer offers `atm` or `dsmark`.
  - nftables: `Hook::{NetdevIngress, InetIngress, NetdevEgress}` (use
    `Hook::Ingress` and `Hook::Egress`, numbered by the family),
    `Hook::to_u32` (use `number(family)`), and the chain setters
    `Chain::{hook, chain_type, priority, policy, device}` and
    `DeclaredChainBuilder::{hook, chain_type, priority, policy, device}`
    (use `base(BaseChain::..)`).

  `Connection::<FibLookup>::lookup_with_mark`, deprecated in 0.34.0, stays.
