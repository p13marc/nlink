- **`syscall_batch`: a datagram larger than 32 KiB no longer fails the
  receive or loses a datagram.** `recv_batch` and `poll_recv_batch` read
  into 32 KiB slots and returned `InvalidData` when a datagram did not fit
  one, dropping the datagrams the same `recvmmsg` had read; a large one
  behind smaller ones was cut by the kernel and lost. Each slot now has
  room for 1 MiB, the cap of the other receive paths, wherever the
  datagram is in the batch. The slots are allocated once per thread and
  not zeroed: 32 MiB of address space, of which only the pages the kernel
  writes are used. A datagram past 1 MiB is reported as `FrameTruncated` in
  its place, after the ones before it (#945).
