- **Smaller TC fixes** (#959):
  - a `RateLimiter` whose IFB was deleted outside nlink applies and
    reconciles again. The redirect the IFB left behind, a matchall at the
    limiter's priority sending to no device, was not recognised, and the
    new redirect was refused with `EEXIST`. `remove` deletes it too;
  - `RateLimiter::remove` leaves an `ingress` qdisc alone when the limiter
    had no IFB and no redirect there. It deleted any empty one;
  - a `/0` subnet rule in `PerHostLimiter` and `PerPeerImpairer` converges.
    Its flower carried an address key with an all-zero mask, which the
    kernel does not dump back, so every reconcile deleted and added the
    filter. It carries no address key now;
  - two live filters that differ only by their chain are both seen by a
    declared TC tree. One was dropped as the other's duplicate, so a purge,
    a preserve or an undo lost it;
  - `QfqClassConfig::weight` goes up to 1024, the kernel's maximum. It
    stopped at 1023;
  - a netem's distribution table is in the `QdiscSpec` JSON, as
    `"distribution": [..]`. It was left out with no error, so a
    declaration that went through a file drew its jitter uniformly;
  - an undo puts an fq_codel's target, interval and CE threshold and a
    TBF's burst and mtu back exactly. The kernel reports them rounded down
    to its ticks, and the rounded value sent again rounds down once more:
    a 20 ms target came back as 19998 µs, then 19997;
  - a declared sfq whose `divisor` is below its `flows` converges. The
    kernel caps the flows at the divisor, and the comparison did not;
  - a taprio with no traffic classes sends no priority map, as tc does.
    It sent an all-zero one.
