- **`VlanAction::parse_params` refuses a `push` or `modify` without an id
  instead of panicking.** `push`, `push priority 3` and `modify protocol
  802.1ad` reached an `expect`, from `nlink-tc` and from a declared TC tree
  document alike. They are an error now: ``vlan: push requires `id <vid>` ``
  (#964).
