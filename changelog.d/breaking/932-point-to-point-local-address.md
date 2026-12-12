- **A point-to-point address is known by its local address.** On such an
  address `IFA_ADDRESS` is the peer and `IFA_LOCAL` the interface's own
  address. `get_address_by_ip` compared the peer, and `del_address`,
  `del_address_by_index`, `del_address_v4` and `del_address_if_exists` had
  no way to name it, so `del_address("d0", 10.0.0.1, 32)` failed with
  `EADDRNOTAVAIL` for `10.0.0.1 peer 10.0.0.2`, and `del_address_if_exists`
  read that as "not there". For a caller: `get_address_by_ip` finds the
  address by its local address and no longer by its peer; a delete that
  names no peer finds it on the device and deletes the address; and when
  two point-to-point addresses share the local address and prefix the
  delete is an `InvalidMessage` error naming the peers, to be settled with
  `del_address_config(Ipv4Address::new(..).peer(..))`. `flush_addresses`
  names each address by local address and peer (#932).
