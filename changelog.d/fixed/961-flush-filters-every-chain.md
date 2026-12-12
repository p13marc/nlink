- **`flush_filters` removes the filters of every chain, and only looks at
  the parent it is given.** It listed the filters of every interface in the
  namespace, then deleted each of the parent's with a request that named no
  chain. The kernel looks in chain 0, answers "not found" for a filter in
  any other, and the flush swallowed that: it returned `Ok` with the
  filter still installed (`nlink-tc filter del dev X parent P` and
  `detach_bpf` use it). It also never saw a filter on a class or on a qdisc
  under one, which the interface-wide list does not reach. It now lists the
  one parent and has the kernel flush each chain that holds a filter.
  `TcHandle::ROOT` means the root qdisc, in `flush_filters` and in
  `get_filters_by_parent`: it used to match nothing in the first and ask
  the ingress qdisc in the second (#961).
