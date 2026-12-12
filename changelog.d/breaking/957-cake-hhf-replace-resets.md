- **A cake or hhf replace or change resets what the config leaves unset.**
  The kernel's change keeps every attribute it is not sent, and nlink sent
  only the fields a `CakeConfig` or `HhfConfig` set. So `replace_qdisc` by
  a cake with no `bandwidth` left the live qdisc shaping at the old one,
  where the field's doc says `None` is unlimited. `replace_qdisc` and
  `change_qdisc` over a live cake or hhf now write the kernel's default for
  each unset field, as they have for cake's flags since 0.32 and for netem
  since 0.29: the live qdisc becomes the config. Code that changed one
  field of a cake it did not fully describe (set up by `tc`, say) has to
  pass the whole config. One exception: an hhf's `quantum` defaults to the
  device's MTU plus its header, which nothing reports, so an unset quantum
  is left as it was (#957).
