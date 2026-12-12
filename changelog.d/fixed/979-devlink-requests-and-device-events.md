- **devlink: `set_param`, the health-reporter requests and device events
  work.** Three things were written as the kernel's replies are shaped,
  not its requests:
  - `set_param` put the configuration mode and the value in a
    `PARAM_VALUES_LIST` / `PARAM_VALUE` nest, and a bool as one byte. The
    request takes name, type, mode and value side by side, and a bool is a
    flag: present and empty for `true`, absent for `false`.
  - `health_reporter_recover` and `set_health_reporter` put the reporter's
    name and settings in a `DEVLINK_ATTR_HEALTH_REPORTER` nest. The kernel
    looks for them beside the device's handle.
  - Device notifications were matched on `DEVLINK_CMD_GET`. The kernel
    sends `DEVLINK_CMD_NEW` and `DEVLINK_CMD_DEL` (now exported), so
    `NewDevice` and `DelDevice` were never produced.

  Read against `devlink.yaml` and `devlink.h`, and tested on requests and
  notifications written by hand: there is no `netdevsim` here (#979).
