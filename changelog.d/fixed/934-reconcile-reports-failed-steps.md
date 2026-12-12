- **A reconcile that goes on past a failed step says which step failed.**
  `NetworkConfig::apply_reconcile_with_options` with
  `continue_on_error` kept only the count of changes from each apply: a
  route the kernel refused left `Ok` and a report with nothing about it.
  `ReconcileReport` has an `errors` field now, a `StepFailure` per step the
  last attempt could not run (operation, message, kind, errno, ext-ack,
  context, object, namespace), and `is_success()`. A step that fails with a
  transient error (`EBUSY`, `EAGAIN`, an interrupted dump) is retried like
  an error that stops an attempt, and `changes_made` counts the changes of
  every attempt, not the last one's alone (#934). With `verify` on as well, the report carries the steps where the
  reconcile used to answer "did not converge".
