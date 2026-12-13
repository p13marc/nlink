- **`pfifo_head_drop`, a GRED's virtual queues, and more of tc's
  spellings.**
  - `PfifoHeadDropConfig`: the packet FIFO that drops its oldest packet
    when full. `PfifoConfig`'s one `limit`, under the other kind.
  - `GredVqConfig`: one GRED virtual queue's RED parameters (`limit`,
    `min`, `max`, `avpkt`, `burst`, `bandwidth`, `probability`, `prio`,
    `ecn`, `harddrop`), sent with `change_qdisc` after `GredConfig`'s
    setup, one request per queue, as `tc qdisc change … gred … vq N` is.
    The EWMA weight, the probability's log and the idle damping table are
    derived as tc derives them. `GredConfig::parse_params` named these
    words "not modelled"; it now names `GredVqConfig`.
  - cake's names for a round-trip time: `datacentre`, `lan`, `metro`,
    `regional`, `internet`, `oceanic`, `satellite`, `interplanetary`.
  - a clock by tc's names, for etf and taprio: the `CLOCK_` prefix is
    optional and case does not matter (`clockid tai`).
  - `0x` and octal numbers where tc reads base 0, and a hexadecimal size
    (`util::parse::get_size("0x10")`); see the behaviour change for which
    numbers those are.

  `nlink-tc` takes both kinds, and sends a gred line with `vq` and no
  `setup` as the queue's change (#1001).
