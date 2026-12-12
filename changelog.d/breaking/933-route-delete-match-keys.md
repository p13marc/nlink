- **A route delete matches what it names, not the builder's add-time
  defaults.** `Ipv4Route` and `Ipv6Route` sent type unicast, protocol `boot`
  and a link or universe scope in a delete whenever the caller had set
  none, and the kernel compares each of the three when it is set. So
  `del_route_v4` / `del_route_v6` found only link-scope routes installed
  with `proto boot`: a route through a gateway, a `proto static`, `dhcp` or
  `ra` route and a blackhole answered `ESRCH`, and the `_if_exists` forms
  returned `Ok(false)` with the route still installed. For a caller: a
  delete with no `route_type`, `protocol` or `scope` now removes the first
  route that has the destination, table and whatever else was named
  (gateway, device, metric, preferred source), as `ip route del` does. A
  delete that should take only a `boot` route has to say
  `.protocol(RouteProtocol::Boot)`. Adds are unchanged (#933).
