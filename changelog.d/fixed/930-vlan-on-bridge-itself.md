- **VLANs on the bridge device itself can be added, deleted and made the
  PVID.** `add_bridge_vlan(BridgeVlanBuilder::new(10).dev("br0"))`,
  `set_bridge_pvid("br0", 10)` and `del_bridge_vlan("br0", 1)` all failed
  with `EOPNOTSUPP`: the kernel hands a VLAN request to the device's master
  unless it says `self`, and nlink never said it. The VLAN methods look the
  device up and send `BRIDGE_FLAGS_SELF` for a bridge, which is `bridge vlan
  add dev br0 vid 10 self`. By name that costs nothing; by index it is one
  `RTM_GETLINK` more, which the new `BridgeVlanBuilder::on_bridge()` spares.
  `master()` was documented as doing this and does not: it is a flag of the
  VLAN, and its doc and the `bridge-vlan` recipe say so now (#930).
