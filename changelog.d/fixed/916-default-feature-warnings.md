- **A build with no features warns no more.** Three fields of the private
  nftables rule plan were read only by a `serde` derive, so
  `cargo build -p nlink` warned `field is never read` for each; they are
  gone, with the rule printing that filled them on every diff. CI now runs
  clippy with no features as well as with all of them (#916).
