- **Every seg6local constructor installs, and reads back as installed.**
  Seven of `Srv6LocalBuilder`'s twelve were `EINVAL`: `end_dt4` and
  `end_dt46` sent `SEG6_LOCAL_TABLE` where the kernel takes only
  `SEG6_LOCAL_VRFTABLE`, `end_dx2` sent no `SEG6_LOCAL_OIF`, `end_dx4` and
  `end_dx6` sent no nexthop (the kernel requires one; zero means the inner
  packet's destination), and `end_b6` / `end_b6_encaps` put the mode word
  of `SEG6_IPTUNNEL_SRH` in front of their SRH. The parser read the same
  word, so an End.B6 from `ip` read back with its segments four bytes off,
  and it did not read `vrftable` at all (`EndDT4 { table: 0 }`). An SRH
  that is inserted into the packet (`Srv6Encap::inline()`, End.B6) now has
  the spare slot `ip` gives it; without it the kernel wrote the packet's
  original destination over the last segment. Reading back, the spare slot
  is not listed among End.B6's segments, and an End.DX4 / End.DX6 with a
  zero nexthop is `nexthop: None`, as the builder that sends it. `end_dx2`
  without a device and an End.B6 without segments are refused in words
  before they are sent (#935).
