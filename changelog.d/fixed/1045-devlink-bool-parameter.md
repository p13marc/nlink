- **devlink: a bool parameter reads back as a bool.** The kernel sends a
  bool parameter's value as a flag: the data attribute, empty, when it is
  true, and no attribute when it is false. nlink read true as
  `ParamData::U32(0)` and left false out of `DevlinkParam::values`. Both
  are `ParamData::Bool` now. Setting one was fixed in #979 (#1045).
