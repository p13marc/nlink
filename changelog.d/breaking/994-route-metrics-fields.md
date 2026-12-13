- **`RouteMetrics` has `lock` and `congctl` fields** (#994). A struct
  literal that names every field ends with `..Default::default()` now.
  `RouteMessage::metrics()` fills both.
