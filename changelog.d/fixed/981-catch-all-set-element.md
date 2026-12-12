- **A set's catch-all element (`*`) is read whole, can be written, and no
  longer breaks an apply.** `list_set_elements` returned `* : drop` as an
  element with no key and nothing else: its verdict, timeout and comment
  were dropped. Nothing could write one. And a declared set in the default
  exact mode, once someone ran `nft add element … { * : drop }`, failed
  every apply: the diff listed the kernel's catch-all for removal and the
  writer refused it for its 0-byte key. In an interval set its empty key
  also sorted first and read back as a range from nothing.
  `SetElement::catchall()` builds one, with the data setters
  (`.verdict(..)`, `.value(..)`, `.object(..)`); `add_set_elements`,
  `del_set_elements`, transactions and declared sets write it; a read keeps
  what it carries; and the diff compares it apart from an interval set's
  ranges. A list with two is refused: a set holds one (#981).
