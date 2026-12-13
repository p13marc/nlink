- **A number in a qdisc's `parse_params` is read in tc's base.** tc reads
  some of its numbers in base 0, where `0x10` is 16 and `010` is 8, some
  as sizes, where `010` is 10 and `1k` is 1024, and the rest in base 10.
  nlink read nearly all of them in base 10, so a line tc takes was refused
  (`0x…`) or, with a leading zero, installed another value than tc's:
  - base 0, so **`010` is now 8 where it was 10**: netem's `gap`, its
    rate's overheads and cell size and a slot's `packets`; fq_codel's
    `limit`, `flows`, `quantum` and `drop_batch`; codel's `limit`; fq's
    `limit`, `flow_limit`, `quantum`, `initial_quantum`, `orphan_mask`
    and `buckets`; sfq's `perturb`, `limit`, `divisor`, `flows` and
    `depth`; pie's `limit`, `alpha` and `beta`; cbs's slopes and credits;
    hhf's `limit`, `hh_limit` and `non_hh_weight`; etf's `delta`;
    taprio's `txtime-delay` and a schedule entry's interval;
  - taprio's `flags` is base 0 too: **`flags 10` is ten, where it was read
    as hex (0x10)**. Write `0x10` for hex;
  - a size: pfifo's `limit` (**`010` is ten, where it was read as octal,
    8**), netem's `limit` and a slot's `bytes`, skbprio's `limit`. These
    now take `0x10` and `1k` as well.

  What tc reads in base 10 is unchanged: `bands`, `strict`, `priomap`,
  htb's `r2q` and `direct_qlen`, gred's `vqs` and `default`, cake's
  `overhead` and `mpu`, mqprio's and taprio's `num_tc`, `map` and
  `queues`, and the classes' numbers. A number with no leading zero reads
  as before everywhere (#1001).
