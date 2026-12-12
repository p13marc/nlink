- **Classes under a declared classful leaf are installed.** The TC tree
  apply added every class before it set any leaf, so a class whose qdisc is
  a leaf of the same tree (`.leaf(1:10, 10:, htb).class(10:, 10:1, ..)`)
  failed `ENOENT`, on every apply. Classes and leaves are now installed in
  dependency order, and when the class holding such a leaf is made again,
  the classes under the leaf come back with it (#956).
