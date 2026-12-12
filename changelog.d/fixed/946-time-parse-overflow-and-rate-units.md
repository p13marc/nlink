- **`get_time` refuses a time too long to hold instead of panicking, and
  `Rate::parse` documents its units as they are.**
  `util::parse::get_time("100000000000000000000s")` panicked inside
  `Duration::from_secs_f64`, so a `parse_params` on user input could abort
  the process; it returns `ParseError::OutOfRange`. The rustdoc of
  `Rate::parse` said every unit counts bits per second, while the `bps`
  family counts bytes, as in tc(8): `1mbps` is one megabyte per second. The
  table is corrected and a doctest holds it (#946).
