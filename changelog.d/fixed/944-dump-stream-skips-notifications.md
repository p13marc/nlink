- **A stream dump on a subscribed connection lists no notification.** In
  the default (mutex) mode `DumpStream` and the GENL typed dump stream took
  every datagram with the dump's sequence number as part of the dump. A
  notification carries the sequence number of the request that caused it,
  and another socket's request can share it: an `RTM_DELADDR` then appeared
  as an extra entry of a link dump. Datagrams the kernel sent to a
  multicast group are now skipped, as the eager dumps and the dispatcher
  already did (#944).
