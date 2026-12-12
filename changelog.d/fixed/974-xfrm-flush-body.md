- **`flush_sa` no longer makes the kernel log "4 bytes leftover after
  parsing attributes".** `XFRM_MSG_FLUSHSA`'s body is `struct
  xfrm_usersa_flush`, one byte padded to four; nlink sent eight. The
  kernel read the last four as an attribute that is not one, flushed
  anyway, and warned in the kernel log on every call.
  `xfrm::XfrmUsersaFlush` is 4 bytes: its `_pad` is `[u8; 3]`, where it
  was `[u8; 7]` (#974).
