- **`XfrmSaBuilder::nat_t_udp_encap` installs towards any peer port.** It
  chose `UDP_ENCAP_ESPINUDP_NON_IKE`, an early draft's framing that
  `udp.h` marks unused, whenever the destination port was not 4500, and
  the kernel refuses that for an SA (`EINVAL`, "Unsupported encapsulation
  type for ESP"). Behind a NAT the peer's port is rarely 4500, which is
  the case the method is for. The encapsulation is now `espinudp`
  (RFC 3948) whatever the ports (#971).
