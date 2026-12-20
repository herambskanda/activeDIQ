# POC #1 CSV fixtures (M2d R1, F6-1)

- `poc1-20-users.csv`: the 20 example users of the Request mockup. `poc1-below-threshold-5.csv`: rows 1 to 5.
- Header set `givenName,sn,displayName,sAMAccountName,department` is PROVISIONAL: the bulk CSV parser and its
  alias table (M2b-F5 S11/S12) are not on main, and the ADManager Plus header set has not been read. Rename
  columns here when that slice lands. No password column, no `memberOf`: bulk-created users start disabled
  with a server-generated password.
- `givenName` is the first word of the display name, `sn` the rest (a derivation for the fixture only).
- Logons carry no run id. The harness prefixes each `sAMAccountName` at run time (at most 4 characters, so
  every logon stays within 20) and uploads the prefixed copy. All rows go to ONE target OU chosen by the run.
