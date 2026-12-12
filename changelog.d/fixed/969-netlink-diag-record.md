- **`query_netlink_sockets` lists every netlink socket, with the right
  fields.** `struct netlink_diag_msg` is 28 bytes and was read as 32, with
  a two-byte protocol and a four-byte state. A socket in no multicast
  group sends exactly 16 + 28 bytes, so it was dropped as too short; every
  other socket's port id, peer, inode and cookie were read four bytes
  late, its protocol read as 0, and its groups attribute was missed. In a
  namespace with three netlink sockets the query listed two, both as
  `proto 0 portid 0 groups 0x0`. The record is now laid out as the header
  has it, and the groups bitmap is read as the `unsigned long` it is.
  `SocketInfo::uid()` returns `None` for a netlink socket; it returned the
  port id, which is not a uid (#969).
