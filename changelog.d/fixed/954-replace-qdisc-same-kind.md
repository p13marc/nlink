- **`replace_qdisc` over a qdisc of the same kind works for every kind.** It
  failed `EINVAL` for the kinds the kernel cannot change in place:
  - `drr`, `qfq`, `mq`, `pfifo_fast`, `ingress` and `clsact` have no options
    and no change operation. nlink sent them an empty `TCA_OPTIONS` nest,
    which is what makes the kernel look for one. They send none now, as tc
    does, and a replace leaves the live qdisc as it is;
  - `etf` has no change operation: a new one is grafted over the live one,
    as for `htb` and `sfq`;
  - `mqprio` has none either, and a graft would leave the device without
    traffic classes: the live one is deleted and the new one added
    (`InPlace::Reinstall`, a new variant), unless a qdisc is attached to one
    of its queues, which is `is_not_supported()`;
  - `fq_pie` refuses `flows` on a live qdisc, as `fq_codel` does: a change
    leaves it out, and another value recreates the qdisc.

  `replace_qdisc` and `replace_qdisc_by_index` also put an `ingress` or
  `clsact` at its hook, as `add_qdisc` does; they asked for it at the root,
  which the kernel refuses (#954).
