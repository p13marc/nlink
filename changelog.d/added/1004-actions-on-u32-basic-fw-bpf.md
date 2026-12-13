- **`u32`, `basic`, `fw` and `bpf` filters carry actions** (#1004).
  `U32Filter`, `BasicFilter`, `FwFilter` and `BpfFilter` have
  `actions(ActionList)`, sent as `TCA_*_ACT`; only flower, matchall and
  flow had it, so the usual IFB redirect, `u32 match … action mirred
  egress redirect dev ifb0`, had to be written as a flower.
  `ActionList::parse_params` reads tc's `action <kind> <words> …`, and
  every filter's `parse_params` (flower's included, which refused
  `action`) hands it the words from the first `action` on, so `nlink-tc
  filter add` takes them too. A declared TC tree's u32 and fw filters
  carry actions, in Rust and in a JSON or YAML document. A `bpf` filter
  in direct-action mode runs no list: the kernel ignores it there.
