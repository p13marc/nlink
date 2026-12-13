- **One filter by its handle, and the kernel's flush of a chain** (#1005).
  `Connection::del_filter_by_handle` and `get_filter_by_handle` take the
  parent, chain, protocol, priority and handle, and act on that filter
  alone: `del_filter` names a priority, which the kernel reads as every
  filter there, so several flowers or u32 nodes at one priority could only
  go together. A handle or a priority of 0 is refused, since to the kernel
  either names more than one filter. `flush_filter_chain(dev, parent,
  chain)` empties one chain with the kernel's flush (`RTM_DELTFILTER` with
  `tcm_info` 0); `flush_filters` empties each chain of a parent the same
  way.
