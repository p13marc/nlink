- **`Connection::add_action` returns `Result<u32>`**, the index of the
  action it made, where it returned `Result<()>`. A call that ends in `?;`
  is unaffected; one that binds or matches the `()` takes the index or
  drops it (#1003).
