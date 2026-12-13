- **devlink: trap groups and trap policers** (#1012): `get_trap_groups`,
  `get_trap_group(bus, device, name)`, `get_trap_policers` and
  `get_trap_policer(bus, device, id)` read them, as `DevlinkTrapGroup`
  (generic flag, bound policer, packet and byte counters) and
  `DevlinkTrapPolicer` (rate, burst, drops). Their notifications arrive as
  `DevlinkEvent::{NewTrapGroup, DelTrapGroup, NewTrapPolicer,
  DelTrapPolicer}`; they were dropped.
