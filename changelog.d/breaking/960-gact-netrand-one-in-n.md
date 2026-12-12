- **A gact `random netrand` value is "one packet in N", and the builder
  says so.** The kernel takes the alternate verdict when a random number is
  a multiple of the value, and tc sends the number as typed.
  `GactAction::random(percent, verdict)` scaled it as a share of 65535, so
  `GactAction::pass().random_drop(10)`, documented as 10 %, sent 6553 and
  dropped one packet in 6553; `parse_params` did the same to `random
  netrand drop 25`. For a caller: `random` and `random_drop` are gone.
  `random_one_in(n, verdict)` and `random_drop_one_in(n)` take the divisor:
  10 is 10 %, 4 is 25 %, 1 is every packet. `parse_params` passes the
  number through and, like tc, refuses one above 10000 for `netrand` and
  `determ` alike (#960).
