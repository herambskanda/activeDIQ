package operation

// RowAlerter is the real table writer. The package's own tests cannot import it (opalert imports this
// package), so alerts_wiring_test.go sets it from outside.
var RowAlerter Alerter
