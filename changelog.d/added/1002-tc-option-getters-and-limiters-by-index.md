- **Getters on parsed TC options, and the limiters' missing entry
  points.**
  - `TbfOptions` and `HtbClassOptions` report their rate's framing:
    `overhead()`, `mpu()` and `linklayer()`.
  - `TcMessage::class_options()` reads a class by kind, as `options()`
    reads a qdisc: `ClassOptions::{Htb, Hfsc, Drr, Qfq}`, with
    `HfscClassOptions` (`rt()`, `ls()`, `ul()`, each an `HfscCurve` of
    `m1()`, `d()`, `m2()`), `DrrClassOptions::quantum()` and
    `QfqClassOptions::{weight, lmax}`. The declarative TC tree read these
    privately; `parse_class_options` and the per-kind parsers are public.
  - A framed tbf's `Display` is the framed tbf: it prints `overhead`,
    `mpu` and `linklayer atm`, and its buckets as they were given. The
    text installed an unframed tbf, with an ATM bucket 53/48 too large.
  - `PerHostLimiter::limit(HostMatch, rate, Option<ceil>)`: any match,
    with a ceiling. `HostMatch` was public and no method took one, so a
    subnet, a port or a source could not have a ceiling.
  - `RateLimiter::new_by_index(ifindex)` and
    `PerHostLimiter::new_by_index(ifindex, default_rate)`, as
    `PerPeerImpairer` has. `apply`, `reconcile*` and `remove*` ask the
    connection once what its namespace calls the index, and then are the
    limiter made with that name, IFB included (#1002).
