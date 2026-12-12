- **A pedit `munge offset` writes the field it names, and `retain` means
  what it means to tc.** Three defects, each against what `tc` sends for the
  same words:
  - The width (`u8`, `u16`, `u32`) was skipped and a whole 32-bit word
    written. `munge offset 8 u8 set 5`, an IPv4 TTL of 5, also set the
    protocol to 0 and overwrote half the checksum. The value is now packed
    into its bytes of the word and the others are kept, as tc's
    `pack_key8/16/32` do.
  - `retain <mask>` names the bits to write. It was sent as the kernel's
    mask, which is the bits to **keep**, so `set 0x00b80000 retain
    0x00fc0000` wrote every bit except the six it named.
  - `PeditAction::set_eth_src` (and `ex munge eth src set …`) wrote keys at
    offsets 6 and 10, which the kernel refuses ("Offsets must be on 32bit
    boundaries"). It writes the low half of the word at 4 and the word at 8.

  For a caller: the width is now required in `munge offset`, as in tc, so a
  line written for the old reading (`offset 8 set 5 retain 0xff`) is an
  error instead of an edit with the opposite mask; a value that does not fit
  the width and a field that crosses a 32-bit boundary are errors too.
  `to_params` writes `offset <off> u32 <op> <value> retain <bits written>`.
  `PeditAction::set_raw` / `add_raw` are unchanged: they take the kernel's
  own key, a word offset and the mask of bits kept, and now say so (#962).
