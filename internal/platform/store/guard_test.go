package store

import "testing"

func TestIsRoleSettingChange(t *testing.T) {
	for sql, want := range map[string]bool{
		"ALTER ROLE CURRENT_USER SET search_path = pg_catalog": true,
		"alter user current_user set role = 'x'":               true,
		"ALTER ROLE CURRENT_USER PASSWORD 'x'":                 true,
		"ALTER GROUP g ADD USER u":                             true,
		"ALTER DATABASE d SET search_path = x":                 true,
		"ALTER SYSTEM SET work_mem = '1GB'":                    true,
		"ALTER\n\t/* c */ ROLE x RESET ALL":                    true,
		"ALTER -- c\n ROLE x RESET ALL":                        true,
		"ALTER /* ; */ ROLE x RESET ALL":                       true,
		"SELECT 1; ALTER ROLE x SET a = b":                     true,
		"DO $$ BEGIN EXECUTE 'AL' || 'TER ROLE x'; END $$":     true,
		"do language plpgsql $f$ begin end $f$":                true,
		// lexing differences must not hide a statement
		`SELECT E'\' -- '; ALTER ROLE x SET a = b`:  true,
		`SELECT '\' -- '; ALTER ROLE x SET a = b`:   true,
		"SELECT $$ -- $$; ALTER ROLE x SET a = b":   true,
		"SELECT $q$ ' $q$; ALTER ROLE x SET a = b":  true,
		"SELECT 1 /* /* nested */ */; ALTER ROLE x": true,
		"SELECT \"a;b\"; ALTER ROLE x SET a = b":    true,
		// ordinary statements
		"INSERT INTO t (a) VALUES ($1) ON CONFLICT (a) DO NOTHING":          false,
		"INSERT INTO t (a) VALUES ($1) ON CONFLICT (a) DO UPDATE SET a = 1": false,
		"SELECT 'alter role x'":                   false,
		"SELECT $$ALTER ROLE x$$":                 false,
		"SELECT 1 -- ALTER ROLE x":                false,
		"/* ALTER ROLE x */ SELECT 1":             false,
		"SELECT \"alter\" FROM \"role\"":          false,
		"SELECT user_id, role FROM users":         false,
		"UPDATE roles SET alter = 1 WHERE a = $1": false,
		"": false,
	} {
		if got := isRoleSettingChange(sql); got != want {
			t.Errorf("isRoleSettingChange(%q) = %v; want %v", sql, got, want)
		}
	}
}

// The lexer is shared with isTxControl: a COMMIT hidden by a lexing difference is found too.
func TestIsTxControlLexing(t *testing.T) {
	for sql, want := range map[string]bool{
		"SELECT $$ -- $$; COMMIT":            true,
		`SELECT E'\' -- '; COMMIT`:           true,
		"SELECT 'COMMIT'":                    false,
		"SELECT $$; COMMIT$$":                false,
		"SELECT 1 $1 ON CONFLICT DO NOTHING": false,
	} {
		if got := IsTxControl(sql); got != want {
			t.Errorf("isTxControl(%q) = %v; want %v", sql, got, want)
		}
	}
}

func TestIsChannelStatement(t *testing.T) {
	for sql, want := range map[string]bool{
		"NOTIFY c":                        true,
		"notify c, 'p'":                   true,
		"LISTEN c":                        true,
		"LISTEN *":                        true,
		"/* c */ NOTIFY\tc":               true,
		"-- c\nNOTIFY c":                  true,
		"SELECT 1; NOTIFY c":              true,
		"SELECT 1;LISTEN c":               true,
		"SELECT $$ -- $$; NOTIFY c":       true,
		`SELECT E'\' -- '; NOTIFY c`:      true,
		`SELECT '\' -- '; LISTEN c`:       true,
		"UNLISTEN *":                      false,
		"UNLISTEN c":                      false,
		"SELECT 'NOTIFY c'":               false,
		"SELECT $$LISTEN c$$":             false,
		"SELECT 1 -- NOTIFY c":            false,
		"/* LISTEN c */ SELECT 1":         false,
		"SELECT notify, listen FROM t":    false,
		"UPDATE t SET notify = true":      false,
		"INSERT INTO listen (a) VALUES 1": false,
		"":                                false,
	} {
		if got := isChannelStatement(sql); got != want {
			t.Errorf("isChannelStatement(%q) = %v; want %v", sql, got, want)
		}
	}
}
