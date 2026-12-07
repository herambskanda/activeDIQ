// Package pgharness is the throw-away PostgreSQL environment the schema fitness jobs share
// (fitness-tenancy, fitness-domain-keys): an ephemeral container per major version, the two-role
// bootstrap contract of ADR-0002 (owner and runtime role, tenancy-fitness.md "Bootstrap contract") and
// the migration sequence applied under the owner role. One harness, so a migration that passes one job
// was provisioned exactly as it passes the other.
package pgharness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/testlab/harnessdocker"
	"github.com/skenzeriq/activediq/migrations"
)

// Role names of the bootstrap contract. The installer (T-0037) creates the same two roles; the job
// provisions them the same way so a migration written under the job runs unchanged in production.
const (
	DefaultOwnerRole   = "activediq_owner" // runs migrations, owns every object, is neither superuser nor BYPASSRLS
	DefaultRuntimeRole = "activediq_app"   // the application: owns nothing, has no BYPASSRLS, no TRUNCATE, no CREATE
	// CatrustRole is the third role (fleet-contract "Gateway client-CA pool", T-0712): NOLOGIN, owns the one
	// function fleet_ca_trust_anchors() and holds a column-limited SELECT on fleet_ca. The installer makes the
	// owner role a member of it (ALTER FUNCTION ... OWNER TO needs that); the runtime role is never a member.
	CatrustRole = "activediq_catrust"
)

// CatrustMemberships is the installer spec for the trust-anchor reader: the roles that are members of it,
// and nothing else. fitness-tenancy compares the catalog with this list (F-POOL-2).
var CatrustMemberships = []string{DefaultOwnerRole}

// defaultImages pins the PostgreSQL images by index digest (multi-arch), so a run is reproducible and
// a new minor release is an edit that the review sees. FITNESS_TENANCY_IMAGE_<major> overrides one.
var defaultImages = map[string]string{
	"16": "postgres:16-alpine@sha256:16bc17c64a573ef34162af9298258d1aec548232985b33ed7b1eac33ba35c229",
	"18": "postgres:18@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722",
}

// Server is one ephemeral PostgreSQL container.
type Server struct {
	Version string
	Image   string

	id        string
	slot      bool   // this server holds a harnessdocker PostgreSQL slot until Stop
	addr      string // host:port on the loopback interface
	adminPass string
	ownerRole string
	appRole   string
	ownerPass string
	appPass   string
	extraBoot []string
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return hex.EncodeToString(b)
}

// DockerAvailable reports whether a Docker daemon answers.
func DockerAvailable(ctx context.Context) error {
	if _, err := exec.LookPath("docker"); err != nil {
		return errors.New("docker not found: the schema fitness jobs run against ephemeral PostgreSQL containers")
	}
	if out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		return fmt.Errorf("the Docker daemon is not reachable: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// StartServer starts PostgreSQL <version> in a throw-away container on a random loopback port, waits
// until it accepts TCP connections and creates the two roles. The caller must Stop it. ctx bounds the wait
// for a slot (give it no short deadline: it is infrastructure, see harnessdocker.StartTimeout); the start
// itself is bounded by harnessdocker.StartTimeout from the moment the slot is held.
func StartServer(ctx context.Context, version string, extraBootstrap []string) (*Server, error) {
	image := os.Getenv("FITNESS_TENANCY_IMAGE_" + version)
	if image == "" {
		image = defaultImages[version]
	}
	if image == "" {
		return nil, fmt.Errorf("no PostgreSQL image known for major version %q (known: 16, 18)", version)
	}
	s := &Server{
		Version: version, Image: image, adminPass: randHex(12), ownerPass: randHex(12), appPass: randHex(12),
		ownerRole: DefaultOwnerRole, appRole: DefaultRuntimeRole, extraBoot: extraBootstrap,
	}
	// fsync and friends off: the container is thrown away, and the probes write thousands of rows.
	harnessdocker.Reap() // containers a killed earlier run left behind
	// Host-wide cap on processes running these containers; Stop gives it back. The start deadline
	// (harnessdocker.StartTimeout) counts from here, not from the caller's start: a wait for a slot is not
	// start time. No slot is an error, never a go-ahead without one.
	ctx, cancel, err := harnessdocker.AcquireForStart(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	s.slot = true
	// No --rm: a container that exits must stay long enough for its log to reach the error. Stop removes it.
	runArgs := append([]string{"run", "-d"}, harnessdocker.RunArgs()...)
	runArgs = append(runArgs, harnessdocker.InitArgs()...)
	runArgs = append(runArgs, harnessdocker.DataArgs(image)...)
	runArgs = append(runArgs, "-e", "POSTGRES_PASSWORD="+s.adminPass, "-p", "127.0.0.1::5432", image,
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off")
	out, err := exec.CommandContext(ctx, "docker", runArgs...).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			out = exit.Stderr
		}
		s.Stop()
		return nil, fmt.Errorf("docker run %s: %v: %s", image, err, strings.TrimSpace(string(out)))
	}
	s.id = strings.TrimSpace(string(out))
	out, err = exec.CommandContext(ctx, "docker", "port", s.id, "5432/tcp").CombinedOutput()
	s.addr = strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if err != nil || !strings.Contains(s.addr, ":") {
		err = fmt.Errorf("docker port: %s; container log: %s", s.addr, harnessdocker.Logs(ctx, s.id))
		s.Stop()
		return nil, err
	}
	if err := s.waitReady(ctx); err != nil {
		s.Stop()
		return nil, err
	}
	if err := s.createRoles(ctx); err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

// ID is the container id, so a harness can attach the server to a network of its own (T-1466).
func (s *Server) ID() string { return s.id }

// Stop removes the container and its anonymous volume (docker rm -f -v).
func (s *Server) Stop() {
	if s.id != "" {
		harnessdocker.Remove(s.id)
		s.id = ""
	}
	if s.slot {
		harnessdocker.Release()
		s.slot = false
	}
}

func (s *Server) dsn(user, pass, db string) string {
	host, port, _ := strings.Cut(s.addr, ":")
	if i := strings.LastIndex(s.addr, ":"); i >= 0 {
		host, port = s.addr[:i], s.addr[i+1:]
	}
	host = strings.Trim(host, "[]")
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable", host, port, user, pass, db)
}

func (s *Server) connect(ctx context.Context, user, pass, db string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(s.dsn(user, pass, db))
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg)
}

func (s *Server) waitReady(ctx context.Context) error {
	err := harnessdocker.WaitReady(ctx, s.id, harnessdocker.ReadyTimeout, func(ctx context.Context) error {
		// The image's entrypoint first runs a temporary server that listens on a socket only, so a
		// TCP connection that answers is the real, final server.
		c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		var one int
		return c.QueryRow(ctx, "SELECT 1").Scan(&one)
	})
	if err != nil {
		return fmt.Errorf("PostgreSQL %s did not become ready: %w", s.Version, err)
	}
	return nil
}

func (s *Server) createRoles(ctx context.Context) error {
	c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	for _, r := range []struct{ name, pass string }{{s.ownerRole, s.ownerPass}, {s.appRole, s.appPass}} {
		// CREATE ROLE takes no bind parameters: the name is quoted as an identifier, and the password
		// is set through set_config-free server-side quoting with quote_literal.
		var stmt string
		if err := c.QueryRow(ctx,
			`SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', $1::text, $2::text)`,
			r.name, r.pass).Scan(&stmt); err != nil {
			return err
		}
		if _, err := c.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("create role %s: %w", r.name, err)
		}
	}
	// The trust-anchor reader: no login, no password, created before the first migration, and the owner
	// role is its only member. The runtime role is deliberately not.
	var stmt string
	if err := c.QueryRow(ctx,
		`SELECT format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', $1::text)`, CatrustRole).Scan(&stmt); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("create role %s: %w", CatrustRole, err)
	}
	if err := c.QueryRow(ctx, `SELECT format('GRANT %I TO %I', $1::text, $2::text)`, CatrustRole, s.ownerRole).Scan(&stmt); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("grant %s to %s: %w", CatrustRole, s.ownerRole, err)
	}
	return nil
}

// revokeLargeObjects is the installer's per-database step (T-1352): lo_create and the rest of the client-side
// large-object API are executable by PUBLIC, and only the bootstrap superuser (their owner) can revoke
// that, so the migration role cannot. Run as the superuser, connected to the product database.
const revokeLargeObjects = `DO $lo$
DECLARE f record;
BEGIN
  FOR f IN SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname LIKE 'lo\_%' OR p.proname IN ('loread', 'lowrite'))
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION pg_catalog.%I(%s) FROM PUBLIC', f.proname, f.args);
  END LOOP;
END
$lo$`

// revokeSharedChannels is the installer's second per-database step (T-2558): pg_notify, pg_logical_emit_message and
// the session-level advisory-lock functions are executable by PUBLIC; only the superuser can revoke that. The
// migration role is granted the one session lock the migration runner takes, separately (see NewDatabase).
const revokeSharedChannels = `DO $ch$
DECLARE f record;
BEGIN
  FOR f IN SELECT p.proname, pg_get_function_identity_arguments(p.oid) AS args FROM pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (p.proname IN ('pg_notify', 'pg_logical_emit_message')
      OR p.proname ~ '^pg_(try_)?advisory_lock(_shared)?$')
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION pg_catalog.%I(%s) FROM PUBLIC', f.proname, f.args);
  END LOOP;
END
$ch$`

// Database is one fresh database on the server with the bootstrap applied.
type Database struct {
	Name string
	s    *Server
}

// NewDatabase creates an empty database owned by the owner role and applies the bootstrap contract:
// the owner owns schema public; the runtime role may use it, and gets DML (never TRUNCATE) on every
// table and USAGE on every sequence the owner creates there, and nobody but the owner may create
// temporary objects.
func (s *Server) NewDatabase(ctx context.Context) (*Database, error) {
	name := "fit_" + randHex(6)
	a, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
	if err != nil {
		return nil, err
	}
	var stmt string
	if err := a.QueryRow(ctx, `SELECT format('CREATE DATABASE %I OWNER %I', $1::text, $2::text)`, name, s.ownerRole).Scan(&stmt); err != nil {
		_ = a.Close(ctx)
		return nil, err
	}
	_, err = a.Exec(ctx, stmt)
	_ = a.Close(ctx)
	if err != nil {
		return nil, fmt.Errorf("create database: %w", err)
	}
	d := &Database{Name: name, s: s}
	c, err := d.Admin(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close(ctx)
	// TEMPORARY is granted to PUBLIC by default; the contract withholds it from the runtime role. The
	// database name cannot be a bind parameter, so the statement is built with format(%I).
	var revokeTemp string
	if err := c.QueryRow(ctx, `SELECT format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', $1::text)`, name).Scan(&revokeTemp); err != nil {
		return nil, err
	}
	if _, err := c.Exec(ctx, revokeTemp); err != nil {
		return nil, fmt.Errorf("revoke temporary: %w", err)
	}
	// lo_create and the client-side large-object API are executable by PUBLIC and only the superuser can
	// revoke that (T-1352): the contract withholds them from the runtime role.
	if _, err := c.Exec(ctx, revokeLargeObjects); err != nil {
		return nil, fmt.Errorf("revoke large-object functions from PUBLIC: %w", err)
	}
	if _, err := c.Exec(ctx, revokeSharedChannels); err != nil {
		return nil, fmt.Errorf("revoke cross-tenant channel functions from PUBLIC: %w", err)
	}
	boot := []string{
		`GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO %1$I`,
		`ALTER SCHEMA public OWNER TO %1$I`,
		`REVOKE ALL ON SCHEMA public FROM PUBLIC`,
		`GRANT USAGE ON SCHEMA public TO %2$I`,
		`ALTER DEFAULT PRIVILEGES FOR ROLE %1$I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %2$I`,
		`ALTER DEFAULT PRIVILEGES FOR ROLE %1$I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %2$I`,
	}
	boot = append(boot, s.extraBoot...)
	for _, b := range boot {
		var run string
		if err := c.QueryRow(ctx, `SELECT format($1::text, $2::text, $3::text)`, b, s.ownerRole, s.appRole).Scan(&run); err != nil {
			return nil, err
		}
		if _, err := c.Exec(ctx, run); err != nil {
			return nil, fmt.Errorf("bootstrap %q: %w", b, err)
		}
	}
	return d, nil
}

// OwnerRole and AppRole are the names of the migration role and the runtime role on this server.
func (s *Server) OwnerRole() string { return s.ownerRole }
func (s *Server) AppRole() string   { return s.appRole }

// CatrustRole is the name of the trust-anchor reader role on this server.
func (s *Server) CatrustRole() string { return CatrustRole }

// Server returns the server the database lives on.
func (d *Database) Server() *Server { return d.s }

// ConnectAdmin opens a superuser connection to the server's maintenance database. Tests use it to give
// a role a power the checks must catch; the jobs themselves use Database.Admin.
func (s *Server) ConnectAdmin(ctx context.Context) (*pgx.Conn, error) {
	return s.connect(ctx, "postgres", s.adminPass, "postgres")
}

// Admin, Owner and App open a connection to the database as the superuser (for catalog reads), the
// migration role and the runtime role.
func (d *Database) Admin(ctx context.Context) (*pgx.Conn, error) {
	return d.s.connect(ctx, "postgres", d.s.adminPass, d.Name)
}
func (d *Database) Owner(ctx context.Context) (*pgx.Conn, error) {
	return d.s.connect(ctx, d.s.ownerRole, d.s.ownerPass, d.Name)
}
func (d *Database) App(ctx context.Context) (*pgx.Conn, error) {
	return d.s.connect(ctx, d.s.appRole, d.s.appPass, d.Name)
}

// Drop removes the database.
func (d *Database) Drop(ctx context.Context) {
	a, err := d.s.connect(ctx, "postgres", d.s.adminPass, "postgres")
	if err != nil {
		return
	}
	defer a.Close(ctx)
	var stmt string
	if a.QueryRow(ctx, `SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE)', $1::text)`, d.Name).Scan(&stmt) == nil {
		_, _ = a.Exec(ctx, stmt)
	}
}

// Migration is one SQL file of the sequence.
type Migration struct {
	Name string
	Path string
	SQL  string
}

// NameProblem is a migration file name that breaks the NNNN_<owner>_<what>.sql rule.
type NameProblem struct{ File, Msg string }

// migrationName is the blueprint §1 naming: NNNN_<owner>_<what>.sql, one forward-only sequence.
var migrationName = regexp.MustCompile(`^(\d{4})_[a-z0-9]+(_[a-z0-9]+)*\.sql$`)

// ListMigrations returns the *.sql files of dir in application order. A missing directory or one with
// no SQL file is an empty list: the state before the first migration lands. Files whose names break the
// rule are reported as problems and left out.
func ListMigrations(dir string) ([]Migration, []NameProblem, error) {
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var ms []Migration
	var ps []NameProblem
	seen := map[string]string{}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			ps = append(ps, NameProblem{e.Name(), "migration file names are NNNN_<owner>_<what>.sql (lower case, digits and underscores)"})
			continue
		}
		if prev, dup := seen[m[1]]; dup {
			ps = append(ps, NameProblem{e.Name(), "number " + m[1] + " is also used by " + prev})
		}
		seen[m[1]] = e.Name()
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		ms = append(ms, Migration{Name: e.Name(), Path: filepath.Join(dir, e.Name()), SQL: string(b)})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].Name < ms[j].Name })
	return ms, ps, nil
}

// Apply runs migrations under the owner role, in order. A migration that fails to apply is returned as
// (name, message): the sequence must apply on an empty database, so a failure is a finding, not a tool
// error. An error is returned only when the owner role cannot connect.
func Apply(ctx context.Context, d *Database, ms []Migration) (failed, msg string, err error) {
	c, err := d.Owner(ctx)
	if err != nil {
		return "", "", fmt.Errorf("cannot connect as the migration role: %w", err)
	}
	defer c.Close(ctx)
	for _, m := range ms {
		// No arguments: pgx sends the whole file through the simple protocol, which allows many
		// statements. There is nothing to bind, and the file is repository content, not input.
		if _, err := c.Exec(ctx, m.SQL); err != nil {
			return m.Name, strings.TrimSpace(err.Error()), nil
		}
		// Statements that cannot run in the file's transaction (VACUUM) follow it, as the runner does.
		for _, stmt := range migrations.After(m.SQL) {
			if _, err := c.Exec(ctx, stmt); err != nil {
				return m.Name, strings.TrimSpace(err.Error()), nil
			}
		}
	}
	return "", "", nil
}

// SetExtraBootstrap replaces the extra superuser SQL that NewDatabase runs in every new database
// (owner role as %1$I, runtime role as %2$I). Tests use it to give a role a power a check must catch.
func (s *Server) SetExtraBootstrap(sql []string) { s.extraBoot = sql }

// StartServers starts one container per major version in parallel and returns them by version. A
// version already present in supplied is used as it is (the tests share servers) and is not stopped by
// the returned release function. Each new server gets extraBootstrap (see SetExtraBootstrap).
func StartServers(ctx context.Context, versions []string, supplied map[string]*Server, extraBootstrap []string) (map[string]*Server, func(), error) {
	servers := map[string]*Server{}
	var started []*Server
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	for _, ver := range versions {
		if s := supplied[ver]; s != nil {
			servers[ver] = s
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := StartServer(ctx, ver, extraBootstrap)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			servers[ver] = s
			started = append(started, s)
		}()
	}
	wg.Wait()
	release := func() {
		for _, s := range started {
			s.Stop()
		}
	}
	if firstErr != nil {
		release()
		return nil, nil, firstErr
	}
	return servers, release, nil
}

// AppDSN is the runtime role's DSN for this database, as a URL a server container can take.
func (d *Database) AppDSN() string { return d.s.dsn(d.s.appRole, d.s.appPass, d.Name) }

// AppDSNAt is AppDSN for a client that reaches the server at hostPort (for example an address on a
// Docker network) instead of the published loopback port.
func (d *Database) AppDSNAt(hostPort string) string {
	host, port, _ := strings.Cut(hostPort, ":")
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable", host, port, d.s.appRole, d.s.appPass, d.Name)
}
