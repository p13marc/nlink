- **`TcpInfo::snd_wscale()` and `rcv_wscale()` return each other's old
  value, and `delivery_rate_app_limited` is one bit.** `tcp_info` packs
  the two window scales into one byte of bitfields and the app-limited
  flag into the next. On a little-endian machine the field declared first
  is in the low bits; nlink read `snd_wscale` from the high nibble, so a
  socket `ss -i` shows as `wscale:0,7` reported 7 and 0. And the flag was
  "the byte is not 0", where the byte also holds
  `tcpi_fastopen_client_fail`: a client whose fast open had failed read
  as app-limited for good. Both are read as the header declares them, on
  either endianness. The two bits next to the flag are the new
  `TcpInfo::fastopen_client_fail` (`TcpFastopenClientFail`: no cookie,
  data not acknowledged, SYN retransmitted); a `TcpInfo` built as a
  struct literal needs the field or `..Default::default()` (#974).
