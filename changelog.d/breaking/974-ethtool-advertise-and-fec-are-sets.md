- **`LinkModesBuilder::advertise` and `FecBuilder::mode` set the whole
  list.** The modes one request names become the advertised link modes
  (or the configured FEC encodings), as with `ethtool -s dev advertise
  <mask>` and `ethtool --set-fec dev encoding <names>`. nlink sent them
  as a masked change, which only adds: a mode advertised before stayed
  advertised, and `rs` after `baser` asked for both. The bitset goes out
  with `ETHTOOL_A_BITSET_NOMASK` now. A caller that advertised modes one
  request at a time to accumulate them names them all in one request.
  And FEC `off` is sent as `None`, the kernel's name for it; `Off` was
  answered "bit name not found" (#974).
