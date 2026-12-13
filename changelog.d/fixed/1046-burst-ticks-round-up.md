- **A burst is converted to ticks as tc computes it.** `calc_xmittime`
  cut its floating-point result down, so a burst whose time came out at
  819199.99… ticks (64 KiB at 10 mbit) was sent as 819199, where tc 6.15
  and later round up to 819200. A police or HTB burst that tc installed
  never matched nlink's declaration of the same line. It rounds up now,
  as iproute2 has since its 2025 rounding fix. An object an earlier nlink
  installed is one tick off and is replaced once on the first reconcile.
  The TBF mtu read back from a dump is now searched for on both sides of
  the dumped bytes (#1046).
