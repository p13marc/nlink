- **An `fw` filter can say which mark it matches, so a declared one
  installs.** An fw filter's handle is the mark, and `FwFilter` had nowhere
  to put it: `add_filter` sent handle 0, which the kernel refuses with
  options, and an fw filter in `NetworkConfig::tc` failed every apply with
  `EINVAL`. `FwFilter::mark(mark)` carries it, `parse_params` reads tc's
  `handle <mark>[/<mask>]`, and `to_params` writes it, so a tree in JSON
  keeps it. The declared tree compares the mark, and an fw filter declared
  without one says so instead of `EINVAL` (#968).
- **`dump_actions("")` lists the actions of every kind nlink has a builder
  for.** It was documented
  to, and returned nothing: the kernel dumps one kind at a time and answers
  a request that names none with an empty dump. It now asks once for each
  kind nlink has a builder for (#968).
