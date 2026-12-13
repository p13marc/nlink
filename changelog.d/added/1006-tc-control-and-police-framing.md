- **tc's CONTROL words for every action, and police packet rates and
  framing** (#1006). Every action kind that takes a verdict reads tc's
  `goto chain N`, `jump N` and `trap`; bpf and simple take a bare verdict,
  as tc writes them. `to_params` writes them in those words: a gact goto is
  `goto chain N` (tc refuses `goto_chain`, which is still read), a bpf or
  simple verdict is bare. `PoliceAction::packet_rate(per_sec, burst)` is
  tc's `pkts_rate`/`pkts_burst`, and `overhead`, `mpu` and `linklayer` its
  framing words, which a declared police now compares; `parse_params` reads
  all five, and a bare exceed verdict, and refuses what tc refuses (a packet
  rate beside a byte rate, one of the pair without the other) and framing
  without a byte rate, which tc drops without a word.
