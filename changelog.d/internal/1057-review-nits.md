Two corrections to #1012's code, which no release has shipped; neither
changes what its fragments in `added/` say:
- `get_trap_group` and `get_trap_policer` ask the kernel for the one object
  instead of filtering a dump, so an unknown device is `ENODEV` on kernels
  before per-instance dump filtering (about 6.4) too;
- an ethtool `uint` attribute of a length other than 4 or 8 bytes reads as
  absent, not as its first bytes.
