- **Rule selectors `tos`, `uid_range`, `suppress_ifgroup`, and the `goto`
  and `l3mdev` actions** (#991), on `RuleBuilder` and in a declaration
  (`PolicyRuleBuilder::{tos, uid_range, suppress_ifgroup, goto, l3mdev}`,
  `RuleAction::{Goto, L3mdev}`, and the matching `DeclaredRule` fields with
  their JSON). `r.l3mdev()` is the one rule a VRF setup needs. A live rule
  with one of these could not be read as a declaration, so it could be
  neither declared nor put back by an undo.
