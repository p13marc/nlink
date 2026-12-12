- **A regular chain that rules jump to can be recreated.** Recreating a
  chain (its comment changed under `recreate_on_comment_change`, or it
  became a base chain) sent its `DELCHAIN` while rules in other chains, and
  verdict map elements, still jumped to it. The kernel refuses that with
  `EBUSY`, so the apply failed, every time. What holds the chain now lets
  go of it first, as it already did for a recreated set:
  - a rule nlink wrote that jumps or goes to it is deleted and put back in
    its place, shown in the chain's cascade as "the chain it jumps to is
    recreated";
  - a declared verdict map's elements that jump to it are removed and
    added back;
  - an undeclared verdict map the apply deletes is emptied first;
  - a rule nlink did not write blocks the recreate, as `Blocked::Bound`
    naming the chain and the rule, before anything is sent.

  A map element that held a recreated object and was no longer declared
  was also removed and added back on every apply; it stays removed (#985).
