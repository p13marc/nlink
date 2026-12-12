- **Setting a per-VLAN option no longer clears the VLAN's PVID and untagged
  flags.** `set_bridge_vlan_entry_options` sent its request without
  `BRIDGE_VLAN_INFO_ONLY_OPTS`, so the kernel first re-added the VLAN with
  no flags: a port's `1 PVID Egress Untagged` became a bare `1`, and
  untagged traffic on the port was dropped from then on. For a caller: the
  VLAN's membership is left alone, and options for a VLAN the port is not a
  member of fail with `ENOENT` (`is_not_found()`) where they used to add the
  VLAN. Add it first with `add_bridge_vlan` (#929).
