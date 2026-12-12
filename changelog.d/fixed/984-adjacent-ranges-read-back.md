- **Two adjacent ranges of an anonymous set read back as two ranges.** In
  an interval set a start element followed by another start ends just
  below it, and that is how `nft` writes adjacent ranges in an anonymous
  set or map. `list_set_elements` closed the first start at the top of the
  key space: `ip daddr vmap { 10.0.0.0/24 : jump a, 10.0.1.0/24 : jump b }`
  listed its first range as `10.0.0.0 – 255.255.255.255`. It reads as
  `10.0.0.0 – 10.0.0.255`, as the kernel matches it. This reached the
  imperative list and the resync snapshot; the declarative diff does not
  look at anonymous sets (#984).
