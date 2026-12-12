- **`detach_bpf` removes bpf filters, and only those.** It flushed the
  clsact hook, taking any flower, matchall or u32 there with the programs.
  It now deletes the hook's `bpf` filters, in every chain, and leaves the
  rest; `flush_filters` is still the call that empties a hook (#968).
- **`block`, `is_blocked` and `unblock` know their own filter.** Any
  matchall at priority 1 for every protocol counted as the block. With
  someone else's there (a mirror, a mark), `is_blocked` was true, `block`
  did nothing and `unblock` deleted it. The block is now told by what
  `block` installs: a matchall whose one action is a `gact drop`. With
  another filter at priority 1, `is_blocked` is false, `unblock` leaves it,
  and `block` fails with the kernel's error and the filter in the way
  named, since nothing can be put ahead of it (#968).
- **A goto to a chain past 2^28 - 1 is an error.** A verdict has 28 bits
  for the chain, and `tc_act_goto_chain` masked the rest away: a goto to
  chain 2^28 + 5 went to chain 5. It now returns `Option<i32>`, `None` past
  the limit. `GactAction::goto_chain`, and `goto_chain` on a flower or a
  matchall, fail when the filter or action is sent, and their
  `parse_params` refuse the number, as tc does (#968).
