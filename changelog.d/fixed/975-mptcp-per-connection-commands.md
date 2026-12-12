- **MPTCP's per-connection commands reach the kernel.** `announce_addr`,
  `del_addr`, `create_subflow` and `destroy_subflow` built their requests
  from `MPTCP_ATTR_*`, the attributes of the events the kernel sends. The
  commands take the path manager's `MPTCP_PM_ATTR_*`, with each address in
  a nest, so the kernel refused every one as "missing required inputs".
  They are written as `mptcp_pm.yaml` lists them now: a subflow's `backup`
  and device go with its local address, and an announcement carries the
  `signal` flag the kernel requires. Checked against a live connection
  under a userspace path manager, with `ip mptcp monitor` on both ends
  (#975).
