- **ethtool notifications arrive as the events of their kind.** The event
  parser matched a notification's id against the `*_GET` commands. Those
  are the user→kernel ids; the kernel numbers its own messages separately,
  and a notification is `ETHTOOL_MSG_*_NTF`. A features change
  (`FEATURES_NTF`, 13) therefore arrived as `Unknown { cmd: 13 }`, and so
  did every other kind. They are matched on the `_NTF` ids now, and each
  is read by the parser of the matching getter, so an event carries what
  the getter returns: `FeaturesChanged` has the four bit sets, where it
  had the device's name alone, and `RingsChanged`, `ChannelsChanged`,
  `CoalesceChanged` and `PauseChanged` have every field. A notification's
  bit sets are compact, so read a bit by its index. `LinkStateChanged` is
  never produced: the kernel has no such notification (#976).
