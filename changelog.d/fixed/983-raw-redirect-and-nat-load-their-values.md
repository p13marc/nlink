- **A `RedirExpr` or `NatExpr` pushed with `Rule::expr` redirects to the
  port and address it carries.** The raw expressions name a register and
  hold the value beside it, and only the typed statements (`Rule::redirect`,
  `dnat`, `snat`) loaded the register. So `Rule::expr(RedirExpr::new()
  .port(3128))` after `tcp dport 80`, the form the 0.30 migration guide
  gives, installed as `redirect to :tcp dport` and sent the connection to
  port 80, with no error; a DNAT built this way went to whatever the
  registers held. Lowering a rule now writes the `Immediate`s for a raw
  redirect's port and a raw NAT's IPv4 address and port, unless the caller
  pushed its own load of that register just ahead. `NatAddr::Reg` is
  still the caller's to load (#983).
