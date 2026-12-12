- **`add_class` and `add_filter` refuse an object that exists.** Both sent
  `NLM_F_CREATE` without `NLM_F_EXCL`, so the kernel ran its change on a
  class or filter that was already there: a second `add_class` for `1:10`
  with another rate rewrote the class and returned `Ok`, and a second
  `add_filter_full` for the same handle (an explicit one, an fw mark, a
  route's derived handle) retargeted the first. Every `add_class*` and
  `add_filter*` method, and `nlink-tc class add` / `filter add`, now answer
  `is_already_exists()` and leave the kernel as it was, as `tc class add`
  and `tc filter add` do. Code that relied on the upsert calls
  `replace_class` / `replace_filter` (create or update) or `change_class` /
  `change_filter` (update only). This is the class and filter half of #486
  (#949).
