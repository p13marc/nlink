- **A resync drains the whole backlog before its snapshot.** After an
  overflow, `ResyncStream` discards what was queued before it and then
  takes a snapshot. It read "no cooperative budget left", which tokio
  answers after 128 reads in one poll, as "nothing queued": with the
  default receive buffer the backlog is hundreds of datagrams, so the
  snapshot was taken early and the rest of the backlog was delivered on
  top of it, stale. A mirror kept addresses that no longer existed. The
  drain now reads outside the budget, and yields on its own count (#941).
