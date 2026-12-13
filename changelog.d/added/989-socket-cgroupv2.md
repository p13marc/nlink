- **`socket cgroupv2 level <n>`** (#989). `SocketMatch::Cgroupv2 { level,
  id }` and `Field::SocketCgroupv2 { level }` match the id of a socket's
  cgroup's ancestor at a level, which nft resolves from a path such as
  `"user.slice"`: the id is the inode number of the cgroup's directory. The
  kernel refuses the key without its level, which nlink could not send, so
  such a rule was refused when it was lowered, and one nft wrote read back
  as an unknown expression; it now installs, reads back and lifts.
  `nft_syntax()` gives `None` for it: nft prints the cgroup's path, which
  it finds in the host's cgroup filesystem.
