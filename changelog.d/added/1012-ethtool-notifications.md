- **ethtool: the remaining settings notifications have events** (#1012):
  `EthtoolEvent::{WolChanged, EeeChanged, FecChanged, ModuleChanged,
  PlcaChanged, DebugChanged, PrivFlagsChanged, PhyChanged}`, with the new
  `ModulePower` (`ModulePowerModePolicy`, `ModulePowerMode`) and `Plca`
  types. Each was `Unknown { cmd }`. MAC merge, cable test and module
  firmware flash notifications stay `Unknown`.
