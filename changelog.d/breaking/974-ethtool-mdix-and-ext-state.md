- **ethtool's MDI-X status and extended link state read as the kernel
  numbers them.** `MdiX::from_u8` started `Mdi` at 0, where `ethtool.h`
  has `ETH_TP_MDI_INVALID`: `LinkInfo::tp_mdix` and `tp_mdix_ctrl` read
  MDI-X as `Mdi`, auto as `MdiX`, and a device that reports nothing (a
  veth) as `Mdi` where `ethtool` prints "Unknown". And
  `LinkExtState::from_u8` started `Autoneg` at 1, where `enum
  ethtool_link_ext_state` starts it at 0: `LinkState::ext_state` was the
  state before the real one, and an autonegotiation failure was `Ok`.
  Both read the header's values now. `LinkExtState::Ok` is gone, since the
  kernel has no such state (a link that is up reports none, and
  `ext_state` is `None`); a value nlink has no name for is
  `LinkExtState::Unknown(n)`, and the enum is no longer `Default`.
  `MdiX::number()` is the kernel's value (#974).
