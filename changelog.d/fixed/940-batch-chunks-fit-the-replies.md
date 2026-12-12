- **A large batch returns every result.** `Batch::execute` split a batch
  by request bytes only, and the kernel queues one reply per operation
  before the first is read: past about 400 operations the receive buffer
  overflowed, the read failed `ENOBUFS` and every result was lost (in
  dispatcher mode, a 30 s timeout). A chunk is now also bounded by what its
  replies take of the socket's receive buffer, about 120 small operations
  at the default size, so a batch of 1000 routes makes about ten round
  trips where it claimed five; a larger `set_rcvbuf` gives larger chunks
  (#940).
