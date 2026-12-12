- **A batched route keeps its device.** `Batch::add_route` encoded every
  route without `RTA_OIF`, also one built with `dev_index()`, so a device
  route failed `ENODEV` and a gateway route was installed on whatever
  device the kernel picked; `Batch::del_route` left the device out too and
  could delete another device's route. For a caller: a `dev_index()` route
  now goes out with its device, in adds and in deletes, multipath hops
  included. A route whose device is a name (`dev("eth0")`) is no longer
  sent without it: that operation's result is an `InvalidMessage` error
  that says to use `dev_index()`, since a batch resolves no name, and the
  other operations go out as before (#939).
