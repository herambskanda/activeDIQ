package store

import (
	"errors"
	"strings"
)

// ErrServerSettings is returned for a statement in a transaction body that could change the server's
// stored settings: ALTER ROLE / USER / GROUP / DATABASE / SYSTEM, or DO (an anonymous code block that
// can run any of them through EXECUTE). PostgreSQL lets an ordinary role set its own per-role defaults
// (https://www.postgresql.org/docs/current/sql-alterrole.html), and a default set that way applies to
// every new connection of every tenant and outlives a restart. No SQL has run.
var ErrServerSettings = errors.New("store: ALTER ROLE/USER/GROUP/DATABASE/SYSTEM and DO are not allowed inside a store transaction: they change settings for every tenant")

// settingsObjects are the second words of an ALTER statement that stores server-side defaults or
// credentials.
var settingsObjects = map[string]bool{"ROLE": true, "USER": true, "GROUP": true, "DATABASE": true, "SYSTEM": true}

// isRoleSettingChange reports whether sql contains a statement ErrServerSettings refuses. It is a
// guard rail, not the only defence: Open refuses a runtime role that has stored settings and pins the
// session parameters that matter in the connection's startup packet, which role defaults cannot override.
//
// It reads the statements with the scanner shared with the transaction-control guard (Lexings), which
// handles comments, dollar quotes, E-strings and both backslash readings.
func isRoleSettingChange(sql string) bool {
	for _, lexing := range Lexings(sql) {
		for _, stmt := range lexing {
			f := strings.Fields(stmt)
			switch strings.ToUpper(f[0]) {
			case "DO":
				return true
			case "ALTER":
				if len(f) > 1 && settingsObjects[strings.ToUpper(f[1])] {
					return true
				}
			}
		}
	}
	return false
}
