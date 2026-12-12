- **Replacing an IPv4 address with another in its subnet no longer leaves
  the device without an address.** Where `promote_secondaries` is off (the
  kernel's default; systemd turns it on), deleting a primary address deletes
  the other addresses of its subnet too. A plan adds before it deletes, so
  the new address became a secondary of the old one and went with it; if
  the device had no other address, every IPv4 route through it went as well.
  The same happened to the declared secondaries of a primary that was
  removed, or recreated for a new label, broadcast or flag, and in the undo
  of such an apply. A plan's address delete now removes that address alone:
  the secondaries the kernel took, and the routes that went with them, are
  put back as they were, and the step's summary line says so. Nothing is
  sent where the kernel promoted a secondary instead (#931).
