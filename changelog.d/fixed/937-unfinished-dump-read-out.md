- **A dump left unfinished no longer makes the next dumps fail `EBUSY`.**
  The kernel ends a dump only at its `NLMSG_DONE` and refuses another on
  the socket until then. A `DumpStream` dropped before its end, or an eager
  dump whose future was dropped or timed out, left it running, and the
  dumps that followed on that connection (or on its next borrower from a
  `ConnectionPool`) failed: four in a row after one item of `stream_links()`
  with 300 links. The connection now remembers a dump it has not seen the
  end of, and the next dump reads the rest out before it sends, without
  waiting for the kernel. `DumpStream::cancel().await` is new and does that
  at once. The stream's documentation said dropping it was safe; it says
  what happens now (#937).
