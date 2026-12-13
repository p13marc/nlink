- **`syscall_batch`: a datagram over 32 KiB is read whole wherever it is in
  a batch** (#945). One queued behind smaller ones was cut to its slot by
  the kernel and lost. Each slot now has room for 1 MiB, the cap of the
  other receive paths. A batch of slots is 32 MiB of address space, not
  zeroed, taken from a pool shared by every thread for the length of one
  receive (two are kept idle), so it scales with the receives in flight,
  not with the threads. A datagram past 1 MiB is reported as
  `FrameTruncated` in its place, after the ones before it.
