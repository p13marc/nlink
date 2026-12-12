- **A request made while a `DumpStream` is open answers.** The stream
  holds the connection, and a request (in dispatcher mode, a dump) waited
  for it outside every timeout: from the task that reads the stream,
  forever. The wait is now bounded by the operation timeout and fails with
  an error that names the cause, `ErrorKind::DumpStreamActive`
  (`Error::is_dump_stream_active()`), not a timeout. A stream read to its
  end releases the connection there and then, where it used to hold it
  until it was dropped. A connection with `no_timeout()` still waits
  (#938).
