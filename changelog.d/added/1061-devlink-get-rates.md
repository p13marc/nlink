- **`Connection::<Devlink>::get_rates`** reads every rate object back
  (`devlink port function rate show`): each port's leaf and each node,
  with its `tx_share`, `tx_max` and parent (#1061). `nlink-devlink rate
  show` prints them.
