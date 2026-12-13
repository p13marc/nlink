- **codel, fq, fq_pie and cake can be declared.** `QdiscSpec` gains
  `Codel`, `Fq`, `FqPie` and `Cake`, each holding the kind's config, so
  `NetworkConfig::qdisc("eth0", |q| q.spec(CakeConfig::new()...))` and a TC
  tree's leaves take them, a second apply changes nothing, and a replaced
  one comes back from the undo as it was. In JSON they read
  `{"cake": {"bandwidth": "10mbit", "flow_mode": "dual-srchost"}}`, with
  tc-cake(8)'s words for the modes. A cake is compared in full, a parameter
  left out being the kernel's default; for the other three only what the
  config sets is sent and compared, as for fq_codel. fq's refill delay and
  fq_pie's update interval are kept in jiffies and compared as such.
  `QdiscOptions` gains `Codel(CodelOptions)` and `Fq(FqOptions)`, with a
  `Display` in tc's words, so `TcMessage::options()` reads those two kinds
  (#1000).
