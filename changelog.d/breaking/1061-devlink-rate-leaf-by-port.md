- **A devlink rate leaf is found by its port (#1061).** A leaf is the rate
  of a VF or SF port, and the kernel finds it by the port's index;
  `add_rate` and `set_rate` only ever sent a name, so no leaf could be
  set, which is most of what devlink-rate is for. `DevlinkRate::leaf(bus,
  dev, port_index)` builds one, and `set_rate` sends its port.
  `DevlinkRate::new` builds a node (it built a leaf no request could
  address), the `rate_type` setter is gone, and `DevlinkRate` has a
  `port_index` field. `add_rate` refuses a leaf, which only the driver
  creates, and no rate request carries `DEVLINK_ATTR_RATE_TYPE`, which the
  kernel's rate commands do not take. Found walking the release
  checklist's devlink-rate item on netdevsim.
