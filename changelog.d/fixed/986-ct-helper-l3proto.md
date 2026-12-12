- **A ct helper declared without an `l3proto` is no longer recreated on
  every apply.** The kernel does not echo a helper's family: it dumps the
  families it found the helper module for. In a bridge table that is
  `inet`, which read back as `Some(1)` against a declared none; in an inet
  table an IPv4-only helper (pptp, irc, netbios-ns) dumps `ip`. Either
  way the diff saw a changed object and deleted and recreated it, with the
  rules that assign it, each time. A helper's `inet` in a bridge table now
  reads as none, and `ObjectConfig::is_met_by` compares a helper's family
  only when the declaration names one (`CtHelperObject::is_met_by`). The
  bridge case was seen, and is tested, on 6.12; the IPv4-only case is from
  the kernel's source and a unit test. A declaration that drops its
  `l3proto` is therefore met by the one-family helper already there
  (#986).
