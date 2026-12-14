package migration

import "github.com/skenzeriq/activediq/internal/platform/tenant"

// RunAbortForTest runs the abort Action with any reason, as a caller of the Action could.
var RunAbortForTest = (*Service).runAbort

// AbortExpiredForTest runs one TTL sweep of a tenant.
var AbortExpiredForTest = (*Service).abortExpired

// MarkSweptForTest records the tenant's TTL sweep as seeded, as the composed server does.
func MarkSweptForTest(s *Service, t tenant.ID) { s.swept.Store(t, true) }
