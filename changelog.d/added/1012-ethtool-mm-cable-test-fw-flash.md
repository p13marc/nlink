- **ethtool: MAC merge, cable tests and module firmware flash** (#1012):
  `get_mm`/`get_mm_by_name` read the MAC merge layer (802.3 frame
  preemption) as `MmState`, with its counters (`MmStats`) when the driver
  keeps them, and `set_mm`/`set_mm_by_name` change it through `MmBuilder`.
  `cable_test` and `cable_test_tdr` (`CableTestTdrBuilder`) start a test on
  the device's PHY. Their notifications, which were `Unknown { cmd }`, are
  `EthtoolEvent::{MmChanged, CableTest, CableTestTdr, ModuleFwFlash}`: a
  cable test's status, each pair's result and the distance to each fault
  (`CableTest`), a TDR test's pulse, steps and amplitudes in order
  (`CableTestTdr`), and a firmware flash's status, message and progress
  (`ModuleFwFlash`). The new attribute enums (`EthtoolMmAttr`,
  `EthtoolCable*Attr`, `EthtoolModuleFwFlashAttr`) and
  `ETHTOOL_FLAG_STATS` are public.
