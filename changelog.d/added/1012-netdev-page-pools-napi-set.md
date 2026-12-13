- **netdev: page pools and NAPI tuning** (#1012): `get_page_pool`,
  `dump_page_pools`, `get_page_pool_stats` and `dump_page_pool_stats`
  read a driver's page pools and, with `CONFIG_PAGE_POOL_STATS`, their
  allocation and recycling counters; `set_napi` (Linux 6.13) sets a NAPI
  instance's `defer_hard_irqs`, `gro_flush_timeout` and
  `irq_suspend_timeout`, which `NetdevNapiReply` now reads back. A pool is
  listed only when its driver names its netdev, which veth's do not.
