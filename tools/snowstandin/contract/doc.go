// Package contract is the ServiceNow contract run of spec e2-10 section 6b: the checks C1 to C10 as one table,
// run against the local stand-in on every build and (slice S6) against a real developer instance on demand,
// the shapes both must answer (shapes.json), and the redaction every recording goes through.
//
// Every entry of shapes.json is "unverified": it is assumed from community sources and nothing has been compared
// with a real ServiceNow instance yet.
package contract
