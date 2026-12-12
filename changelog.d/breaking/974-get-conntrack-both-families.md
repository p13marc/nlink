- **`get_conntrack()` lists the entries of both families.** It was
  documented as "all connection tracking entries" and dumped `AF_INET`
  only: with an IPv4 and an IPv6 entry in the table it returned the IPv4
  one. It sends one `AF_UNSPEC` dump now, as `conntrack -L -f unspec`
  does. A caller that wants IPv4 alone calls the new `get_conntrack_v4()`;
  one that appended `get_conntrack_v6()` to it now has every IPv6 entry
  twice, and drops the second call. `flush_conntrack()` is unchanged: it
  still flushes IPv4 only, and `flush_conntrack_all()` both (#974).
