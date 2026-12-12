- **`Connection::<FibLookup>::new_in(ns)` compiles.** The protocol type
  had no `Default`, so the constructors every other protocol has
  (`new_in`, `Netns::connection`, a `ConnectionPool`) were not there for
  it, and a FIB lookup could only be asked of the caller's own namespace.
  `FibLookup` is `Default` now and uses the shared constructors (#974).
