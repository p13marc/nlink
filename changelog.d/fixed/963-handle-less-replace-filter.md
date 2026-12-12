- **`replace_filter` replaces, and `change_filter` can succeed, without a
  handle.** Both sent `tcm_handle` 0, with which the kernel finds no
  existing flower, u32, basic or bpf filter. So a handle-less
  `replace_filter` was a create: a flower with the same match answered
  `EEXIST` and the old filter stayed (`nlink-tc filter replace` did the
  same), and a handle-less `change_filter` could only fail with `ENOENT`,
  though its own example used one. They now look the handle up first: the
  one filter of the config's kind at the parent, chain, protocol and
  priority. With none there a replace creates and a change is not found, as
  before; with several, the call is refused and names `replace_filter_full`
  / `change_filter_full`, which take the handle. A priority of 0 is left to
  the kernel, as before (#963).
