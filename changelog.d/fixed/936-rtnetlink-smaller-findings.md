- **`get_vlan_tunnels` reads a port's VLAN-to-VNI mappings.** It and
  `get_vlan_tunnels_by_index` returned `[]` for every port: they sent a
  single-link `RTM_GETLINK`, whose reply has no bridge `IFLA_AF_SPEC`, and
  read the reply's header as attributes. They use the `AF_BRIDGE` link dump
  now (#936).
- **Removing a declared rule removes that rule.** The kernel deletes the
  first rule that has what the request names; it does not compare `not`, and
  a selector the request leaves out matches anything. With a kept
  `pref 100 from 10.0.0.0/8 iif eth0 lookup 100` listed ahead of a removed
  `pref 100 not from 10.0.0.0/8 lookup 100`, the plan's delete took the kept
  rule. The delete step now checks which rule went, repeats until it is the
  one meant, and puts the others back (after the other rules of their
  priority); its summary line says so. It refuses when a rule it would take
  first is one a declaration cannot describe (#936).
- **A bridge timer of an odd number of centiseconds converges.** The kernel
  keeps `hello_time`, `forward_delay`, `max_age` and `ageing_time` in
  jiffies, and at HZ=250 an odd value comes back one lower (125 cs reads
  124), so `hello_time(1250 ms)` was sent again on every apply (#936).
