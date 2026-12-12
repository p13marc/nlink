- **A netem with a zero jitter or delay converges.** A declared
  `delay 10ms 0ms`, a zero delay, or a slot with no delays was compared as
  `Some(0)` with a kernel value that reads back as unset, so the qdisc was
  rewritten on every apply of a `NetworkConfig` and every
  `PerPeerImpairer::reconcile`. A zero is now the same as unset in that
  comparison (#953).
