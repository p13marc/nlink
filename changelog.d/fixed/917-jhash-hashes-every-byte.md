- **A `jhash` hashes every byte of its fields, as nft has it (#917).**
  `Generated::Jhash` sent `NFTA_HASH_LEN` as 4 bytes per field, and the
  kernel reads it in bytes. `jhash ip6 saddr` hashed 4 of the address's 16
  bytes, so every source in a /32 got the same mark. `ip6 saddr . tcp
  dport` hashed 8 of 20 bytes. The length is now nft's: a lone field's own
  length (16, or 2 for a port), and the sum of a concatenation's fields
  padded to 4 bytes each. The fields are also loaded where nft loads them,
  from `NFT_REG_2`, after the register the hash writes. So nlink's jhash
  rules are byte for byte the ones nft writes, and a jhash rule that nft
  wrote now reads back as a typed `Generated::Jhash`, where it used to stay
  raw expressions.
