- **An fw filter with no mark and no options installs** (#1019). tc's `fw`
  with nothing after it is the old classifier, which sends a packet to the
  class its mark names. The kernel takes it only without `TCA_OPTIONS`, and
  nlink sent an empty one, so `FwFilter::new()` and `nlink-tc filter add …
  fw` failed with `EINVAL`. An fw with nothing to send now goes without
  the attribute, as tc's does. (The kernel cannot dump such a filter:
  `tc filter show` fails on it as well.)
