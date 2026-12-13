- **`syscall_batch`: a datagram larger than 32 KiB no longer fails the
  receive and loses the ones read with it.** `recv_batch` and
  `poll_recv_batch` read into 32 KiB slots and returned `InvalidData` when a
  datagram did not fit one, dropping the datagrams the same `recvmmsg` had
  read (#945).
