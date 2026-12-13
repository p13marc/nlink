- **nl80211: roam, station and channel-switch events** (#1012):
  `Nl80211Event::{Roam, NewStation, DelStation, ChannelSwitch,
  ChannelSwitchStarted}`, the last two with a `ChannelSwitch` (frequency,
  width, center frequencies, countdown), and the
  `NL80211_CMD_{ROAM,CH_SWITCH_NOTIFY,CH_SWITCH_STARTED_NOTIFY}` and
  `NL80211_ATTR_{CHANNEL_WIDTH,CENTER_FREQ1,CENTER_FREQ2,CH_SWITCH_COUNT}`
  constants. They were dropped.
