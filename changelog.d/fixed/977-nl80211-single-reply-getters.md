- **`get_regulatory` and `get_power_save` return.** Both sent a plain
  request and then read as a dump is read, to an `NLMSG_DONE`. The kernel
  answers a plain request with one message and nothing after it, so each
  call ended in a timeout after 30 seconds. They read that one message
  now. `get_regulatory` stays a plain request and not a dump: a dump also
  lists every self-managed wiphy's own domain, and the result is one
  domain, the global one. Checked against the kernel's side of the
  exchange written by hand, not against a radio (#977).
