- **An ICMP conntrack entry added without a reply tuple matches its
  replies.** `add_conntrack` builds the reply tuple from the original one
  when none is given, and it copied the ICMP type: an echo request's entry
  (`type=8`, or `type=128` for ICMPv6) got a reply tuple of the same type,
  where the kernel tracks the echo reply (`type=0`, `type=129`). No reply
  packet has the request's type, so the entry stayed unreplied. The
  synthesized reply now has the type that answers the request, by the
  kernel's own table (echo, timestamp, information and address-mask; echo
  and node information for ICMPv6). `ConntrackTuple::reply(proto)` is that
  tuple; `mirror()` is unchanged and says so (found with #972).
