- **Four TC inputs that were accepted with another meaning are not.**
  - `PfifoConfig` and `BfifoConfig` with no limit send no options, as tc
    does, and the kernel takes the device's `txqueuelen` (times the MTU
    for bfifo). They sent 1000 packets and 102400 bytes. The `limit` field
    of each is an `Option` now; `.limit(..)` is unchanged. Call
    `.limit(Packets::new(1000))` or `.limit(Bytes::kib(100))` for the old
    queue;
  - `"150%".parse::<Percent>()` and `"-5%"` are errors, as in tc. They
    were 100 % and 0 %. This reaches every `parse_params` that takes a
    percentage (`netem loss 150%`); a JSON config already refused them.
    `Percent::new` still clamps;
  - `PoliceAction::parse_params` refuses a `rate` without a `burst`, as tc
    does. It installed `burst 0b`, a bucket every packet exceeds;
  - `PerHostLimiter::reconcile` over a `PerPeerImpairer`'s tree, and the
    reverse, is an error that names the other recipe's leaves. Both build
    an HTB `1:` with default class `0xffff`, and each rewrote the other's
    classes, leaves and filters as its own. `ReconcileOptions::
    with_fallback_to_apply(true)` rebuilds the tree, as for any other
    foreign root (#959).
