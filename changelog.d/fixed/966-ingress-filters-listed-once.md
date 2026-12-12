- **A filter on a classic `ingress` qdisc is listed once.**
  `get_filters_by_index`, `get_filters` and `list_bpf_programs` ask the
  root qdisc and three hook handles, and sch_ingress returns its one block
  for each of the three: every filter came back three times, and
  `nlink-tc filter show` printed it three times. The ingress handle is
  asked first, and the two clsact hooks only when it had nothing (#966).
