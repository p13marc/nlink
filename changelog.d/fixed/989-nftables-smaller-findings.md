- **Smaller nftables fixes from the pre-release review** (#989):
  - `SetElement::mark_range(7, 7)`, a range of one mark, goes into an
    interval set. It was refused with "range end [] is not at or after its
    start".
  - Recreating an object (a limit whose rate changed) no longer fails
    with `EBUSY` when a map nobody declared still names it: the apply
    deletes that map, and now empties it before the object goes.
  - A refused `destroy_table`, `destroy_chain`, `destroy_set` … reads
    "destroy chain inet t/c: Device or resource busy — something still
    uses it" and carries its `ErrorObject`. It read "message type 27 inet
    t", with no object and no hint.
  - An object notification that names its type and carries no data, as a
    delete may, keeps its type: `ObjectInfo::object_type()` is no longer
    `None` for it, and its event's `object_key()` is its creation's (the
    key is by `ObjectInfo::type_number()`, new). 6.12 sends the data, so
    this was not seen there.
