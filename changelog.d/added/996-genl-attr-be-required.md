- **`be` and `required` on `#[genl_attr(...)]`** (#996, nlink-macros).
  `#[genl_attr(EXPR, be)]` declares an attribute in network byte order: a
  `u16`, `u32` or `u64` field (or an `Option` of one), or a `repr` /
  `bitflags` field of 16 or 32 bits. No derive could declare one, though
  the runtime helpers existed. `#[genl_attr(EXPR, required)]` makes an
  absent attribute an error that names the struct and the field, where
  the field read as its default; a required `GenlEnum` or nested group
  can be declared bare, without `Option`. Both work in
  `#[derive(GenlMessage)]` and `#[derive(NetlinkAttrs)]`, and a misuse
  (`be` on a string, `required` on an `Option`, `be` with `nested` or
  `sint`) is a compile error at the field.
