- **A detached process's exit-status file appears with the code in it.**
  `NetnsCommand::exit_status_file` created the file and then wrote it, so a
  caller that waited for the file to exist could read it empty. It is
  written under a temporary name and renamed into place (#1023).
