- **MACsec XPN** (#1012): `MacsecLink::cipher_suite` and `icv_len` choose
  the cipher at create (the kernel refuses to change it later), and
  `MacsecSaBuilder::xpn(ssci, salt)` adds an SA to an XPN SecY with its
  salt, its SSCI and a 64-bit packet number. `MacsecTxSa::ssci` and
  `MacsecRxSa::ssci` read the SSCI back. A PN's width now follows the SA,
  not its value, so a small PN on an XPN SecY, which the kernel refused,
  goes as 64 bits. The SA examples set the key id the kernel requires,
  and the `genl_macsec` example's apply runner deactivates its SAs before
  deleting them; it failed at its first add.
