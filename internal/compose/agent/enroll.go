package agent

import (
	"context"

	"github.com/skenzeriq/activediq/internal/compose/enrolbind"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
)

// Enroll runs the client side of enrolment with the single-use token. The token comes from the
// caller (the CLI reads it from stdin, never argv) and is not retained. The state lands in the
// enrolment directory named by the local configuration.
func Enroll(ctx context.Context, m dial.Material) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	loc, err := LoadLocal(path)
	if err != nil {
		return err
	}
	if _, err := dial.Enroll(ctx, m, loc.EnrollmentDir, enrolbind.Exchange, enrolOptions()...); err != nil {
		return err
	}
	return nil
}
