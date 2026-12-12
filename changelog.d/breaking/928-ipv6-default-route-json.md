- **An IPv6 default route is written `"destination": "::/0"` in JSON and
  YAML.** Every unspecified /0 destination was written `"default"`, and
  reading takes the family of `default` from the route's `gateway`. So a
  `::/0` route with only a device, a blackhole or unreachable `::/0`, one
  through `nhid` and a multipath one came back as `0.0.0.0/0`, or failed to
  load. A stored plan or undo journal's "delete ::/0 dev wg0" reloaded as
  the IPv4 default route. For a caller: the serialized text of an IPv6
  default route changes, also where it has a gateway and was written
  `"default"`. Documents written before still load as they did, and
  `0.0.0.0/0` is still written `"default"` (#928).
