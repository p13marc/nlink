- **The process that waits for a detached command holds none of the
  caller's descriptors.** With `exit_status_file`, `spawn_detached` leaves
  a small process behind to write the command's exit code. It kept every
  descriptor the caller had open for as long as the command ran: a pipe the
  caller's parent read to its end never closed, a listening socket stayed
  bound after the caller exited. It now points its standard streams at
  `/dev/null` and closes the rest (#942).
