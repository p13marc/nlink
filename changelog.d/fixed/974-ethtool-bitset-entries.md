- **An ethtool request that names more than one bit is accepted.** nlink
  numbered the entries of a bitset 1, 2, 3…, and the kernel takes a single
  type there (`ETHTOOL_A_BITSET_BITS_BIT`). A second entry was `EINVAL`,
  "only ETHTOOL_A_BITSET_BITS_BIT allowed in ETHTOOL_A_BITSET_BITS":
  `set_link_modes` advertising two modes, `set_fec` with two encodings,
  and every `set_wol`, which lists all eight modes. `set_features` was
  spared: the kernel reads a features request with a parser that does not
  check (#974).
