- **An ICMPv6 conntrack entry can be added, read and deleted.** nlink wrote
  and read every ICMP tuple with the ICMPv4 attributes
  (`CTA_PROTO_ICMP_ID/TYPE/CODE`); ICMPv6 has its own
  (`CTA_PROTO_ICMPV6_*`). So `add_conntrack` of an ICMPv6 entry failed with
  `EINVAL`, an ICMPv6 entry the kernel reported read back with
  `icmp_type`, `icmp_code` and `icmp_id` all `None`, and
  `del_conntrack_entry` on it could not name its tuple. The tuple is
  written with the attributes of its protocol, and both sets are read
  (#972).
