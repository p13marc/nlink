- **devlink: param, region and trap notifications** (#1012):
  `DevlinkEvent::{NewParam, DelParam, NewRegion, DelRegion, NewTrap,
  DelTrap}`, each read by the parser of its GET reply, and the
  `DEVLINK_CMD_{PARAM,REGION,TRAP}_{NEW,DEL}` and
  `DEVLINK_ATTR_REGION_SNAPSHOT_ID` constants. They were dropped.
