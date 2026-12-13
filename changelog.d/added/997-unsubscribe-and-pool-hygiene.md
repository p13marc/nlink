- **`Connection::unsubscribe`, `unsubscribe_all` and `subscribed_groups`**
  (#997). A connection could join multicast groups and never leave them:
  only `NetlinkSocket::drop_membership` existed. `Connection::<Route>::
  unsubscribe(&[RtnetlinkGroup])` leaves the groups named;
  `unsubscribe_all()`, on a connection of any protocol, leaves every
  group it joined, whatever joined it; `subscribed_groups()` lists them
  by kernel number, as does `NetlinkSocket::memberships()`.
- **A pooled connection its borrower dirtied is replaced** (#997). A
  `PooledConnection` dropped after its borrower joined or left a group,
  or with a dump not read to its end, used to go back to the pool as it
  was: the next borrower read the previous one's notifications, or got
  a socket with a dump in flight. It is closed now, and
  `ConnectionPool::acquire` builds its replacement when none is idle,
  waking a caller that was waiting.
