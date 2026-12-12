- **An nftables resync snapshot no longer fails when a table or set is
  deleted while it is taken.** `nftables_snapshot` lists a table's sets and
  then asks for each set's elements by name; a table or set removed in
  between (an anonymous `__set0` going with its rule is enough) answered
  `ENOENT`. The snapshot compared the ruleset generation only after a walk
  that succeeded, so the error was returned, and a resync stream yielded it
  and ended, in the situation resync is for. With another connection
  creating and deleting a table in a loop, 93 to 147 of 400 snapshots
  failed that way. "Not found" from a walk during which the generation
  moved is now taken as the commit in between that it is, and the walk is
  repeated; after five tries the error is still "dump interrupted", which
  the stream retries (#982).
