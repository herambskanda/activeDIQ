// Package preflight is the read-only check the server runs against the migration role's connection
// before it applies a single migration (ADR-0011 rule 4, T-1128). It refuses a database the product
// cannot be installed into, and says in plain words what the administrator must change, so an install
// never fails halfway through a migration with an obscure error.
//
// It checks:
//   - pg_trgm is available (the PostgreSQL contrib package is installed and, on a managed service,
//     allow-listed), or already installed in this database, and the migration role may create it;
//   - the database encoding is UTF8 (anything else is refused);
//   - the database ctype is not C/POSIX (only a warning: fuzzy matching degrades for non-Latin keys);
//   - the runtime role cannot EXECUTE a pg_catalog large-object function (T-1352). Migration 0001 checks
//     that on a new install, but an install migrated before T-1352 has 0001 recorded already, so without
//     this check an upgrade applied every migration and then the server refused to start (store.Open).
//   - the runtime role cannot execute the cross-tenant channel functions (pg_notify, pg_logical_emit_message,
//     session-level advisory locks) and the migration role can take its session lock (T-2558).
//
// Check issues only SELECTs: when it refuses, the database is unchanged.
package preflight

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Extension is the one extension the product's migrations create (ADR-0011 rule 4).
const Extension = "pg_trgm"

// Code identifies why Check refused.
type Code string

const (
	// CodeExtensionMissing: pg_trgm is not in pg_available_extensions and not installed.
	CodeExtensionMissing Code = "extension-missing"
	// CodeExtensionNotCreatable: pg_trgm is available but needs a superuser to create, and the
	// migration role is not one.
	CodeExtensionNotCreatable Code = "extension-not-creatable"
	// CodeEncoding: the database encoding is not UTF8.
	CodeEncoding Code = "encoding-not-utf8"
	// CodeLargeObjects: the runtime role, directly, through PUBLIC or through a role it is a member of,
	// can EXECUTE a pg_catalog large-object function (T-1352).
	CodeLargeObjects Code = "runtime-large-object"
	// CodeSharedChannels: the runtime role can still EXECUTE pg_notify, pg_logical_emit_message or a session-level
	// advisory-lock function (T-2558), or the migration role cannot take the migration runner's session lock.
	CodeSharedChannels Code = "shared-channels-open"
)

// RevokeLargeObjectsSQL is the installer's per-database step (T-1352); storetest runs this constant on every
// test database, so the refusal, the upgrade runbook and the tests share one statement. It must run as a superuser (the owner of the pg_catalog functions), connected
// to the activeDIQ database. The refusal and the upgrade runbook quote it.
const RevokeLargeObjectsSQL = `DO $lo$
DECLARE f record;
BEGIN
  FOR f IN SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname LIKE 'lo\_%' OR p.proname IN ('loread', 'lowrite'))
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION pg_catalog.%I(%s) FROM PUBLIC', f.proname, f.args);
  END LOOP;
END
$lo$;`

// Refusal is one reason the server will not migrate. Detail says what was found; Fix says what to do.
// Neither carries connection strings or credentials.
type Refusal struct {
	Code   Code
	Detail string
	Fix    string
}

func (r *Refusal) Error() string {
	return "refusing to migrate: " + r.Detail + " " + r.Fix
}

// Report is what a passing (or refusing) Check learned.
type Report struct {
	// ServerVersionNum is server_version_num, for example 160014.
	ServerVersionNum int
	// Encoding is the database encoding name, for example "UTF8".
	Encoding string
	// Warnings are conditions that do not stop the install, in plain words.
	Warnings []string
}

// Querier is the part of *pgx.Conn Check needs. It must be a connection as the migration owner role.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const (
	versionSQL = `SELECT current_setting('server_version_num')::int`

	// One row: whether the extension can be had. creatable is true when its default version is trusted
	// or does not need a superuser; it is false when the extension is not available at all.
	extensionSQL = `SELECT
  EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = $1) AS available,
  EXISTS (SELECT 1 FROM pg_extension WHERE extname = $1) AS installed,
  COALESCE((SELECT v.trusted OR NOT v.superuser
              FROM pg_available_extension_versions v
              JOIN pg_available_extensions a ON a.name = v.name AND a.default_version = v.version
             WHERE v.name = $1), false) AS creatable,
  COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false) AS is_super`

	// datlocprovider exists from PostgreSQL 15; datlocale (the built-in provider's locale) from 17. Reading
	// the row as JSON keeps one constant statement valid on every supported version: a column the server
	// does not have is simply absent.
	databaseSQL = `SELECT pg_encoding_to_char(d.encoding),
  COALESCE(to_jsonb(d)->>'datlocprovider', ''), d.datctype, COALESCE(to_jsonb(d)->>'datlocale', '')
  FROM pg_database d WHERE d.datname = current_database()`

	// One row: the first role through which the runtime role can EXECUTE a large-object function, and
	// which function, or two empty strings. Same predicate as store.roleRisk and migrations/0001: every
	// role the runtime role is a MEMBER of (itself, PUBLIC through has_function_privilege, and memberships
	// WITH INHERIT FALSE, which SET ROLE still reaches). A missing runtime role makes the oid NULL, the
	// strict pg_has_role returns NULL and nothing is reported: migration 0001 names that problem itself.
	largeObjectSQL = `SELECT COALESCE(r.rolname, ''), COALESCE(r.fn, '') FROM (SELECT 1) one LEFT JOIN LATERAL (
  SELECT x.rolname::text AS rolname, 'pg_catalog.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS fn
    FROM pg_roles x CROSS JOIN pg_proc p
   WHERE pg_has_role(to_regrole($1::text), x.oid, 'MEMBER')
     AND p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname LIKE 'lo\_%' OR p.proname IN ('loread', 'lowrite'))
     AND has_function_privilege(x.oid, p.oid, 'EXECUTE')
   ORDER BY (x.rolname = $1::text) DESC, x.rolname, p.proname
   LIMIT 1) r ON true`
)

// Provider codes of pg_database.datlocprovider.
const (
	providerLibc    = "c"
	providerBuiltin = "b"
)

// RuntimeRole and OwnerRole are the roles the installer creates (migration 0001).
const (
	RuntimeRole = "activediq_app"
	OwnerRole   = "activediq_owner"
)

// channelSQL (T-2558) reads two facts as text: the cross-tenant channel functions (pg_notify,
// pg_logical_emit_message, the session-level advisory locks) the runtime role can EXECUTE, directly, through
// PUBLIC or through any role it is a member of (empty when the role does not exist yet: migration 0001 reports
// that), and whether the connected migration role can EXECUTE pg_advisory_lock(bigint), which the migration
// runner needs. It is a literal; the role name is a parameter. Keep the function selector in step with
// store.sharedChannelFunction.
const channelSQL = `SELECT
  COALESCE((SELECT string_agg(DISTINCT p.oid::regprocedure::text, ', ' ORDER BY p.oid::regprocedure::text)
    FROM pg_roles g, pg_proc p
    WHERE pg_has_role($1::name, g.oid, 'MEMBER') AND NOT g.rolsuper
      AND g.rolname <> current_user AND NOT pg_has_role($1::name, current_user, 'MEMBER') -- the migration role holds the runner's lock by design; a runtime role that is its member is migration 0001's refusal
      AND p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname IN ('pg_notify', 'pg_logical_emit_message')
        OR p.proname ~ '^pg_(try_)?advisory_lock(_shared)?$')
      AND has_function_privilege(g.oid, p.oid, 'EXECUTE')
      AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1::name)), '') AS exposed,
  has_function_privilege('pg_catalog.pg_advisory_lock(bigint)', 'EXECUTE')::text AS can_lock`

// Check reads the catalogs through q and returns a Report. When the install cannot proceed it returns
// the Report together with an error that unwraps (errors.As) to one or more *Refusal. An error that is
// not a *Refusal means the check itself could not run.
func Check(ctx context.Context, q Querier) (Report, error) {
	var rep Report
	if err := q.QueryRow(ctx, versionSQL).Scan(&rep.ServerVersionNum); err != nil {
		return rep, fmt.Errorf("preflight: read the server version: %w", err)
	}

	var refusals []error

	var available, installed, creatable, isSuper bool
	if err := q.QueryRow(ctx, extensionSQL, Extension).Scan(&available, &installed, &creatable, &isSuper); err != nil {
		return rep, fmt.Errorf("preflight: read the extension catalog: %w", err)
	}
	switch {
	case installed:
		// Already in this database: the migration's CREATE EXTENSION IF NOT EXISTS is a no-op.
	case !available:
		refusals = append(refusals, &Refusal{
			Code: CodeExtensionMissing,
			Detail: "the PostgreSQL extension pg_trgm is not available on this server " +
				"(it is not listed in pg_available_extensions).",
			Fix: "Install the PostgreSQL \"contrib\" package that matches this server's major version " +
				"(on Red Hat family systems that is postgresql<N>-contrib; other distributions name it postgresql-contrib " +
				"or include it in the server package) and restart PostgreSQL if the packager asks for it. " +
				"On a managed PostgreSQL service, allow-list pg_trgm in the service's extension settings. " +
				"Nothing has been changed; start activeDIQ again afterwards.",
		})
	case !creatable && !isSuper:
		refusals = append(refusals, &Refusal{
			Code: CodeExtensionNotCreatable,
			Detail: "pg_trgm is available but this server only lets a superuser create it, " +
				"and the migration role is not a superuser.",
			Fix: "Ask a database administrator to run CREATE EXTENSION pg_trgm in the activeDIQ database as a superuser, " +
				"then start activeDIQ again. Nothing has been changed.",
		})
	}

	var provider, ctype, locale string
	if err := q.QueryRow(ctx, databaseSQL).Scan(&rep.Encoding, &provider, &ctype, &locale); err != nil {
		return rep, errors.Join(append(refusals, fmt.Errorf("preflight: read the database encoding: %w", err))...)
	}
	if rep.Encoding != "UTF8" {
		refusals = append(refusals, &Refusal{
			Code:   CodeEncoding,
			Detail: fmt.Sprintf("the database encoding is %s, but activeDIQ needs UTF8.", rep.Encoding),
			Fix: "Create the activeDIQ database with ENCODING 'UTF8' (a database's encoding cannot be changed in place) " +
				"and point activeDIQ at it. Nothing has been changed.",
		})
	} else if weak := weakCtype(provider, ctype, locale); weak != "" {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"the database character classification is %s: fuzzy search still works for Latin text, "+
				"but not for Cyrillic, Greek or CJK names. Create the database with a UTF-8 locale (for example en_US.UTF-8 or C.UTF-8) to fix that.", weak))
	}

	var loRole, loFunc string
	if err := q.QueryRow(ctx, largeObjectSQL, RuntimeRole).Scan(&loRole, &loFunc); err != nil {
		return rep, errors.Join(append(refusals, fmt.Errorf("preflight: read the large-object privileges: %w", err))...)
	}
	if loFunc != "" {
		via := ""
		if loRole != RuntimeRole {
			via = " through its membership in " + loRole
		}
		refusals = append(refusals, &Refusal{
			Code: CodeLargeObjects,
			Detail: fmt.Sprintf("the runtime role %s can EXECUTE %s%s. PostgreSQL grants the large-object functions to PUBLIC by default; "+
				"large objects have no row-level security, so activeDIQ will not start while its runtime role can create them (T-1352).",
				RuntimeRole, loFunc, via),
			Fix: "Connect to the activeDIQ database as a PostgreSQL superuser (the migration role cannot: it does not own these functions) and run:\n" +
				RevokeLargeObjectsSQL + "\n" +
				"If the role was granted EXECUTE directly or through another role, revoke that grant too. " +
				"Nothing has been changed; run the migration again afterwards.",
		})
	}

	var exposed, canLock string
	if err := q.QueryRow(ctx, channelSQL, RuntimeRole).Scan(&exposed, &canLock); err != nil {
		return rep, errors.Join(append(refusals, fmt.Errorf("preflight: read the channel-function privileges: %w", err))...)
	}
	if exposed != "" {
		refusals = append(refusals, &Refusal{
			Code: CodeSharedChannels,
			Detail: "the runtime role " + RuntimeRole + " can execute functions that reach every tenant: " + exposed +
				" (notifications, WAL messages and session-level advisory locks are shared by all tenants).",
			Fix: "As a PostgreSQL superuser, connected to the activeDIQ database, run REVOKE ALL ON FUNCTION pg_catalog.<function>(<arguments>) FROM PUBLIC " +
				"for pg_notify, pg_logical_emit_message, pg_advisory_lock, pg_advisory_lock_shared, pg_try_advisory_lock and pg_try_advisory_lock_shared " +
				"(every overload), and GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO " + OwnerRole + ". " +
				"The installation guide has the script. Nothing has been changed.",
		})
	} else if canLock != "true" {
		refusals = append(refusals, &Refusal{
			Code:   CodeSharedChannels,
			Detail: "the migration role cannot execute pg_advisory_lock(bigint), which the migration runner needs to serialise servers started together.",
			Fix:    "As a PostgreSQL superuser, run GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO " + OwnerRole + " in the activeDIQ database. Nothing has been changed.",
		})
	}

	return rep, errors.Join(refusals...)
}

// weakCtype names the C/POSIX classification the database uses, or "" when it is a Unicode-aware one.
// The ICU provider is not judged: its classification is not read from datctype.
func weakCtype(provider, ctype, locale string) string {
	switch provider {
	case providerLibc:
		if isC(ctype) {
			return strings.ToUpper(ctype)
		}
	case providerBuiltin:
		if isC(locale) {
			return strings.ToUpper(locale)
		}
	}
	return ""
}

func isC(s string) bool { return s == "C" || s == "POSIX" }
