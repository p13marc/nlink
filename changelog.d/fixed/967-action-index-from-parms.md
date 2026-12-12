- **A dumped action has its real index for every kind.** A full action dump
  carries the index only inside the kind's parameters struct, and
  `ActionMessage::index` was read from the first option attribute whatever
  it was. For `ct` that is `TCA_CT_ACTION`, for a `pedit` with extended keys
  the key list, for `ctinfo` its timestamps: `dump_actions("ct")` reported
  index 0 for an action tc lists at 1, and `del_action("ct", 0)` could not
  find it. The parameters attribute is now found by its id, per kind. A
  kind nlink does not know reports 0, not a guess (#967).
