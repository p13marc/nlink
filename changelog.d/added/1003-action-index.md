- **An action takes the index it is given, and `add_action` returns the
  one it got** (#1003). Every action builder has `.index(u32)`, tc's
  `index N`, which `parse_params` reads and `to_params` writes: two filters
  that name one kind and index share the action, and a filter binds to a
  shared action made by `add_action`. Every action's parms carried index
  0, so each filter got an action of its own. `Connection::add_action`
  asks the kernel for its echo (`NLM_F_ECHO`) and returns the index of the
  action it made: the one asked for, or the one the kernel picked. A
  declared TC tree compares an index a filter's action asks for.
