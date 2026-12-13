- **A purge removes the policy rules the config owns** (#990). With
  `PlanOptions::purge`, every rule that carries the config's route protocol
  and that no declared rule equals is removed, as a route is. A rule that
  left the declaration used to stay unless `PlanOptions::previous` named it.
  Another tool's rules are left alone: `ip rule add` leaves the protocol
  `unspec`.
