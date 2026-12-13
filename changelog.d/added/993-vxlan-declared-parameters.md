- **A VXLAN's `ttl`, `tos` and `learning` in a declaration, and `external`
  and `vnifilter` everywhere** (#993).
  - `LinkBuilder::{vxlan_ttl, vxlan_tos, vxlan_learning}`: compared with
    the kernel and changed in place. They could not be declared, so a
    recreated VXLAN, or one an undo put back, came back with the kernel's
    defaults.
  - `VxlanLink::{external, vnifilter}` and `LinkBuilder::{vxlan_external,
    vxlan_vnifilter}` (`IFLA_VXLAN_COLLECT_METADATA`,
    `IFLA_VXLAN_VNIFILTER`): metadata mode, which the bridge VLAN-to-VNI
    mapping is for. The kernel fixes both at creation, so a declared change
    recreates the link.
