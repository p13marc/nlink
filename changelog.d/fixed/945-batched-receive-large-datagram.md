- **`syscall_batch`: a datagram larger than 32 KiB no longer fails the
  receive and loses the ones read with it.** `recv_batch` and
  `poll_recv_batch` read into 32 KiB slots and returned `InvalidData` when a
  datagram did not fit one, dropping the datagrams the same `recvmmsg` had
  read. The next datagram's length is now checked first, and a large one is
  read alone and whole, up to the 1 MiB cap of the other receive paths. A
  large datagram behind smaller ones in the same read is still cut by the
  kernel: the ones before it are returned, then it is reported as
  `FrameTruncated` in its place, then the ones behind it (#945).
