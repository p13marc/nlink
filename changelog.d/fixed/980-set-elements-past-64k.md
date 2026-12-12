- **`add_set_elements` and `del_set_elements` take any number of elements.**
  One message carried the whole list. Past 65535 bytes of it, about 4095
  IPv4 addresses, 2340 IPv6 or 1638 IPv4 ranges, the list's length was
  clamped and the kernel read the rest of the message as attributes of its
  own: 5000 addresses in one call were refused with `ENOENT` for a table
  that exists, or returned `Ok` with 4095 of them added. A `Transaction` or
  a declared set of that size failed at commit. A long list is now split
  between several `NEWSETELEM` / `DELSETELEM` messages in the same batch,
  as `nft` does, so it is still all or nothing; a range's start and end
  stay in one message. Every imperative request is also checked for a nest
  past 64 KiB before it is sent, which only `Transaction` did. And a batch
  is one datagram: the socket's send buffer is grown to fit it
  (`SO_SNDBUFFORCE`, then `SO_SNDBUF`), where a batch past 208 KiB, some
  13000 addresses, used to fail with `EMSGSIZE` (#980).
