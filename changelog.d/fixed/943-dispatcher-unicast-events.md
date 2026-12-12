- **NFLOG delivers on a dispatcher connection.** The kernel sends an NFLOG
  group's packets by unicast, with sequence number 0, and the dispatcher
  dropped every unicast frame no request was waiting for, so
  `Connection::<Nflog>::new()?.with_dispatcher()` yielded nothing. A
  unicast frame with sequence number 0, which no request has, now goes to
  the connection's event streams (#943).
