- **An `ets` without `bands` gets the bands tc gives it.** The kernel
  requires the band count and nlink sent it only when `bands` was set, so
  `ets strict 3 quanta 3500 3000 2500`, one of tc-ets(8)'s examples, and
  `EtsConfig::new().strict(8)` were refused with "Number of bands is a
  required argument". With no `bands`, the count is the strict bands plus
  the quanta, as tc computes it (#955).
