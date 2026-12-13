- **A ct timeout state that leaves the declaration goes back to the
  namespace's timeout (#921).** The kernel reads back every state of a
  `ct timeout` object, including the ones it filled in from the
  namespace's timeouts, so the diff compares only the declared states. A
  state dropped from the declaration kept its old value forever: the same
  declaration gave two kernel states, depending on what was applied
  before. nlink now records the declared states in the object's userdata
  (a TLV of its own, which nft skips) when it creates one. The diff
  recreates the object, with the rules that hold it, when a recorded state
  is no longer declared. An unchanged declaration is still never
  recreated. An object nft made, or nlink made before this release,
  carries no record and compares as before.
