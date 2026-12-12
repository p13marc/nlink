- **A declared filter can move off a class the same apply removes.** The
  tree apply deleted the classes a declaration dropped before it re-set
  the filters that changed, so a filter still pointing at such a class made
  the delete fail `EBUSY` ("HTB class in use"), on every apply. A filter
  that is set again is now unbound before any class is removed (#951).
