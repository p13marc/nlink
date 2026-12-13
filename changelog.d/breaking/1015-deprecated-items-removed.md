- **The items deprecated in 0.33.0 or earlier are removed** (#1015). Each
  was a wrapper over, or an alias of, its replacement; the migration
  guide's table maps every one:
  - the namespace spellings: `namespace::connection_for*`,
    `NamespaceSpec::connection{,_async}`, `Connection::{for_namespace,
    new_in_namespace, new_in_namespace_fd, new_in_namespace_path}`,
    `NetlinkSocket::new_in_namespace_fd`, `ConnectionPool::for_namespace`,
    the facade's `*_in_namespace(&str)` and `*_changes_in_namespace`,
    `Stack::{apply_in_namespace, diff_in_namespace}`, and the
    `namespace_events` module. Use `Connection::new_in{,_async}` and the
    `*_in` forms, which take any `NetnsTarget`.
  - the declarative leftovers: the `DeclaredQdiscType`, `DiffOptions`,
    `StackDiff` and `StackApplyReport` aliases, `ApplyOptions::diff_options`,
    `ConfigDiff::summary` (its text is the diff's `Display`), and
    `Stack::{diff, diff_with, diff_in, diff_in_with}` (use `Stack::plan`
    and `plan_in`).
