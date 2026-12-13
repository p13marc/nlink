- **`MacsecTxSa` and `MacsecRxSa` have an `ssci` field** (#1012): the SSCI
  of an SA on an XPN SecY. A struct literal of either no longer compiles
  without it; `..Default::default()` keeps working.
