- **`TbfOptions` and `HtbClassOptions` have three more fields**:
  `overhead`, `mpu` and `linklayer`. Code that builds one with a struct
  literal adds `..Default::default()`; code that reads one is unaffected.
  A `PerHostLimiter` rule the kernel could not take, a prefix longer than
  its address or a port range that ends before it starts, is now an error
  from `apply`, `reconcile*` and `declare` before anything is sent
  (#1002).
