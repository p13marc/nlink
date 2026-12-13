- **`vlan_tunnel` on a bridge port, and a bridge's own VLANs in a
  declaration** (#992).
  - `BridgePortConfig::vlan_tunnel(bool)` sets `IFLA_BRPORT_VLAN_TUNNEL`,
    which the kernel wants on a port before `add_vlan_tunnel` maps a VLAN
    to a VNI; it took `bridge link set … vlan_tunnel on` first. Declared
    with `port_options(|p| p.vlan_tunnel(true))`, and `nlink-bridge link
    set --vlan-tunnel on`.
  - `bridge_options(|b| b.pvid(1).vlan(10).untagged(20))` declares the
    VLANs of the bridge device itself, as `port_options` does a port's:
    the set is exactly the declared one. An undo puts a removed bridge's
    own VLANs back, where it refused a bridge that had any but its default
    PVID.
