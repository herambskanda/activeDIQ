package migration

// RunAbortForTest runs the abort Action with any reason, as a caller of the Action could.
var RunAbortForTest = (*Service).runAbort

// AbortExpiredForTest runs one TTL sweep of a tenant.
var AbortExpiredForTest = (*Service).abortExpired
