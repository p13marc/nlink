- **An event of a dispatcher connection carries its group and namespace
  id** (#995). `EventMeta::group` and `EventMeta::nsid` were `None` for
  every event of a `with_dispatcher()` connection: the driver read the
  datagram and dropped its control messages. With
  `Connection::listen_all_nsid`, events from other namespaces could not be
  told apart there. `events().await.with_meta()` and
  `into_events().await.with_meta()` now give the same metadata in both
  modes.
