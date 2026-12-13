- **ethtool sends an interface given by index as its index** (#1012).
  Every `Connection<Ethtool>` call that takes an `InterfaceRef` put an
  index through an `RTM_GETLINK` to get a name and sent the name: one
  request more, and a rename in between read another device or none. The
  header carries `ETHTOOL_A_HEADER_DEV_INDEX` now. An index with no device
  fails with the kernel's `ENODEV` (still `is_not_found()`).
