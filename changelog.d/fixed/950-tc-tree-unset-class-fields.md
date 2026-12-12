- **A declared class that drops a field goes back to the default.** The TC
  tree diff compared only the fields a class declared, so a tree that
  dropped `prio(3)` or `cburst(..)` from an HTB class converged with the
  kernel still at `prio 3`. An unset `prio`, ceil burst and (on a leaf)
  quantum are now compared with what a request without them leaves in the
  kernel: 0, the computed burst, and the rate over the qdisc's `r2q`. A
  declared `prio` above 7 is compared as the 7 the kernel keeps. A DRR
  quantum and a QFQ `lmax` default to the device's MTU plus its header,
  which no dump reports: dropping one is seen against
  `PlanOptions::previous`, and puts the default back (the DRR class is made
  again, since a DRR change keeps the old quantum) (#950).
