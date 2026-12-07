// Package storetest is test support for code that talks to PostgreSQL: it starts throw-away PostgreSQL 16
// and 18 containers (ADR-0001: bundled 18, customer-supplied 16 or later) and hands tests an empty
// database provisioned like an install: two roles, activediq_owner and activediq_app, and a database the
// owner owns. Nothing is mocked: PostgreSQL is never mocked (testing-playbook).
//
// Usage, in each test package that needs a database:
//
//	func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }
//
//	func TestX(t *testing.T) {
//		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
//			db := s.NewMigratedDatabase(t) // empty database plus the product's own migrations, cloned from a template
//			...
//		})
//	}
//
// It needs Docker. With no daemon the tests skip locally and fail when CI is set, so a pipeline can
// never go green by not running them. ACTIVEDIQ_TEST_PG_VERSIONS (for example "18") restricts the
// versions; ACTIVEDIQ_TEST_PG_IMAGE_16 / _18 override an image (a mirror, an air-gapped runner).
//
// The image pins match tools/fitness/tenancy/pgenv.go: bump both together.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/skenzeriq/activediq/internal/platform/store/preflight"
	"github.com/skenzeriq/activediq/internal/testlab/harnessdocker"
	"github.com/skenzeriq/activediq/migrations"
)

// Role names of the bootstrap contract (tenancy-fitness.md). The installer creates the same two roles.
const (
	OwnerRole   = "activediq_owner" // runs migrations, owns every object
	RuntimeRole = "activediq_app"   // the application: owns nothing
	// CatrustRole is the trust-anchor reader (fleet-contract "Gateway client-CA pool"): NOLOGIN, owns only
	// fleet_ca_trust_anchors(). The owner role is its only member; the runtime role never is.
	CatrustRole = "activediq_catrust"
)

var images = map[string]string{
	"16": "postgres:16-alpine@sha256:16bc17c64a573ef34162af9298258d1aec548232985b33ed7b1eac33ba35c229",
	"18": "postgres:18@sha256:5a5a84b19854a9ffaa54082c166ff4ec27473a361e496e5ea167f298f2da9722",
}

// readyTimeout bounds how long a new container may take to answer. A variable so a test can expire it.
// evictTimeout bounds how long template() waits for the sessions of the template to end.
const evictTimeout = 30 * time.Second

var readyTimeout = harnessdocker.ReadyTimeout

var (
	mu sync.Mutex
	// servers holds only fully provisioned servers; failed holds why a version's start failed, so that
	// later tests report that error at once instead of paying for (or using) another half-built server.
	servers = map[string]*Server{}
	failed  = map[string]error{}

	isolated bool // MainIsolated: ignore the gate's shared servers
)

// Main runs the package's tests and then removes every container the tests started.
func Main(m *testing.M) int {
	code := m.Run()
	mu.Lock()
	defer mu.Unlock()
	for _, s := range servers {
		s.stop()
	}
	return code
}

// MainIsolated is Main for a package whose tests change cluster-wide state (roles, role memberships and
// attributes: Database.Break): it never uses the gate's shared server (StartShared) and starts its own
// containers, so those changes cannot reach a test package running at the same time.
func MainIsolated(m *testing.M) int {
	isolated = true
	return Main(m)
}

// Versions returns the PostgreSQL major versions the tests run against.
func Versions() []string {
	if v := os.Getenv("ACTIVEDIQ_TEST_PG_VERSIONS"); v != "" {
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return []string{"16", "18"}
}

// EachVersion runs fn as a subtest ("pg16", "pg18") against a server of each version.
func EachVersion(t *testing.T, fn func(t *testing.T, s *Server)) {
	t.Helper()
	for _, v := range Versions() {
		t.Run("pg"+v, func(t *testing.T) {
			fn(t, start(t, v))
		})
	}
}

// Server is one PostgreSQL container with the two roles created.
type Server struct {
	Version string
	Image   string

	id, addr  string
	shared    bool // attached to the gate's shared server (attachShared): cluster-wide state is every package's
	slot      bool // this server holds a harnessdocker PostgreSQL slot until stop
	adminPass string
	ownerPass string
	appPass   string

	tmplMu sync.Mutex
	tmpl   string // the migrated template database, "" until the first NewMigratedDatabase
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func start(t *testing.T, version string) *Server {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if s := servers[version]; s != nil {
		return s
	}
	if err := failed[version]; err != nil {
		t.Fatalf("storetest: %v", err)
	}
	if !isolated {
		s, err := attachShared(version)
		if err != nil {
			t.Fatal(err)
		}
		if s != nil {
			servers[version] = s
			return s
		}
	}
	if why := dockerUnavailable(); why != "" {
		unavailable(t, why)
	}
	s, err := launch(version, false)
	if err != nil {
		failed[version] = err
		t.Fatalf("storetest: %v", err)
	}
	servers[version] = s
	return s
}

// dockerUnavailable returns why Docker cannot be used, or "".
func dockerUnavailable() string {
	if _, err := exec.LookPath("docker"); err != nil {
		return "docker not found"
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		return "the Docker daemon is not reachable: " + strings.TrimSpace(string(out))
	}
	return ""
}

// launch starts one container of the major version and creates the roles. shared raises max_connections
// for a server that many test packages use at once (see StartShared).
func launch(version string, shared bool) (*Server, error) {
	image := os.Getenv("ACTIVEDIQ_TEST_PG_IMAGE_" + version)
	if image == "" {
		image = images[version]
	}
	if image == "" {
		return nil, fmt.Errorf("no PostgreSQL image known for major version %q (known: 16, 18)", version)
	}
	s := &Server{Version: version, Image: image, adminPass: randHex(12), ownerPass: randHex(12), appPass: randHex(12)}
	if err := s.provision(context.Background(), shared); err != nil {
		s.stop()
		return nil, err
	}
	return s, nil
}

// provision starts the container, waits for PostgreSQL and creates the roles. On error the caller stops s.
func (s *Server) provision(ctx context.Context, shared bool) error {
	harnessdocker.Reap() // containers a killed earlier run left behind
	// Host-wide cap on processes running these containers; stop gives it back. No slot is an error.
	if err := harnessdocker.Acquire(ctx); err != nil {
		return err
	}
	s.slot = true
	// No --rm: a container that exits must stay long enough for its log to reach the error. stop removes it.
	runArgs := append([]string{"run", "-d"}, harnessdocker.RunArgs()...)
	runArgs = append(runArgs, harnessdocker.InitArgs()...)
	runArgs = append(runArgs, harnessdocker.DataArgs(s.Image)...)
	runArgs = append(runArgs, "-e", "POSTGRES_PASSWORD="+s.adminPass, "-p", "127.0.0.1::5432", s.Image,
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off")
	if shared {
		runArgs = append(runArgs, "-c", "max_connections=1000")
	}
	out, err := exec.CommandContext(ctx, "docker", runArgs...).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			out = exit.Stderr
		}
		return fmt.Errorf("docker run %s: %v: %s", s.Image, err, strings.TrimSpace(string(out)))
	}
	s.id = strings.TrimSpace(string(out))
	out, err = exec.CommandContext(ctx, "docker", "port", s.id, "5432/tcp").CombinedOutput()
	addr := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	i := strings.LastIndex(addr, ":")
	if err != nil || i < 0 {
		return fmt.Errorf("docker port: %s; container log: %s", addr, harnessdocker.Logs(ctx, s.id))
	}
	s.addr = strings.Trim(addr[:i], "[]") + ":" + addr[i+1:]
	if err := s.waitReady(ctx); err != nil {
		return fmt.Errorf("PostgreSQL %s did not become ready: %w", s.Version, err)
	}
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	if err := s.createRoles(ctx); err != nil {
		return fmt.Errorf("PostgreSQL %s: %w", s.Version, err)
	}
	return nil
}

func unavailable(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf("storetest: %s (CI is set: PostgreSQL integration tests must run, not skip)", why)
	}
	t.Skipf("storetest: %s", why)
}

func (s *Server) stop() {
	if s.id != "" {
		harnessdocker.Remove(s.id) // rm -f -v: the image's anonymous data volume goes too
		s.id = ""
	}
	if s.slot {
		harnessdocker.Release()
		s.slot = false
	}
}

func (s *Server) dsn(user, pass, db string) string {
	i := strings.LastIndex(s.addr, ":")
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable", s.addr[:i], s.addr[i+1:], user, pass, db)
}

func (s *Server) connect(ctx context.Context, user, pass, db string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(s.dsn(user, pass, db))
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg)
}

func (s *Server) waitReady(ctx context.Context) error {
	return harnessdocker.WaitReady(ctx, s.id, readyTimeout, func(ctx context.Context) error {
		// The image's entrypoint first runs a temporary server that listens on a socket only, so a TCP
		// connection that answers is the real server.
		c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		var one int
		return c.QueryRow(ctx, "SELECT 1").Scan(&one)
	})
}

func (s *Server) createRoles(ctx context.Context) error {
	c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	for _, r := range []struct{ name, pass string }{{OwnerRole, s.ownerPass}, {RuntimeRole, s.appPass}} {
		// CREATE ROLE takes no bind parameters: the name and password are quoted server-side.
		var stmt string
		if err := c.QueryRow(ctx, `SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', $1::text, $2::text)`,
			r.name, r.pass).Scan(&stmt); err != nil {
			return err
		}
		if _, err := c.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("create role %s: %w", r.name, err)
		}
	}
	// Created before the first migration, like the installer: NOLOGIN, no password, the owner its only member.
	var stmt string
	if err := c.QueryRow(ctx, `SELECT format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', $1::text)`, CatrustRole).Scan(&stmt); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("create role %s: %w", CatrustRole, err)
	}
	if err := c.QueryRow(ctx, `SELECT format('GRANT %I TO %I', $1::text, $2::text)`, CatrustRole, OwnerRole).Scan(&stmt); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("grant %s to %s: %w", CatrustRole, OwnerRole, err)
	}
	return nil
}

// Database is one empty database owned by the owner role. Nothing is in it until Migrate.
type Database struct {
	Name string
	s    *Server
}

// NewDatabase creates a database for one test and drops it when the test ends.
func (s *Server) NewDatabase(t testing.TB) *Database {
	t.Helper()
	return s.newDatabase(t, "")
}

// NewLatin1Database is NewDatabase with encoding LATIN1, which the install preflight must refuse.
func (s *Server) NewLatin1Database(t testing.TB) *Database {
	t.Helper()
	return s.newDatabase(t, "LATIN1")
}

func (s *Server) newDatabase(t testing.TB, encoding string) *Database {
	t.Helper()
	ctx := context.Background()
	d, err := s.createDatabase(ctx, "t_"+randHex(6), encoding)
	if err != nil {
		t.Fatalf("storetest: %v", err)
	}
	t.Cleanup(func() { d.drop(ctx) })
	return d
}

// createDatabase creates an empty database owned by the owner role and runs the installer's per-database
// steps on it.
func (s *Server) createDatabase(ctx context.Context, name, encoding string) (*Database, error) {
	var err error
	if encoding == "" {
		err = s.maintenance(ctx, `SELECT format('CREATE DATABASE %I OWNER %I', $1::text, $2::text)`, name, OwnerRole)
	} else {
		// A non-default encoding needs template0 and a locale that suits it: C works for every encoding.
		err = s.maintenance(ctx, `SELECT format('CREATE DATABASE %I OWNER %I TEMPLATE template0 ENCODING %L LOCALE_PROVIDER libc LC_COLLATE %L LC_CTYPE %L', $1::text, $2::text, $3::text, 'C', 'C')`,
			name, OwnerRole, encoding)
	}
	if err != nil {
		return nil, fmt.Errorf("create database: %w", err)
	}
	d := &Database{Name: name, s: s}
	if err := d.revokeLargeObjects(ctx); err != nil {
		return nil, err
	}
	if err := d.revokeSharedChannels(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

// maintenance runs, as the superuser on the maintenance database, the one statement that the format query
// builds: database and role names cannot be bind parameters, so they are quoted server-side.
func (s *Server) maintenance(ctx context.Context, format string, args ...any) error {
	c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	var stmt string
	if err := c.QueryRow(ctx, format, args...).Scan(&stmt); err != nil {
		return err
	}
	_, err = c.Exec(ctx, stmt)
	return err
}

func (d *Database) drop(ctx context.Context) {
	_ = d.s.maintenance(ctx, `SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE)', $1::text)`, d.Name)
}

// NewMigratedDatabase is NewDatabase followed by Migrate for the price of a file copy: the first call on a
// server migrates one template database by that same path, and every call clones it. The database is dropped
// when the test ends. TestClonedDatabaseEqualsMigrated holds the clone to the catalog of a migrated one.
//
// A test about the migrations or about installing (it applies some files only, expects Migrate to refuse, or
// changes the database or the cluster before migrating) must keep NewDatabase and Migrate or Apply. So must
// every test of a package that counts rows of a shared catalog (pg_shdepend, pg_database) across the whole
// cluster: the template is one more migrated database in it.
func (s *Server) NewMigratedDatabase(t testing.TB) *Database {
	t.Helper()
	ctx := context.Background()
	tmpl, err := s.template(ctx)
	if err != nil {
		t.Fatalf("storetest: migrated template: %v", err)
	}
	d, err := s.clone(ctx, tmpl)
	if d != nil {
		t.Cleanup(func() { d.drop(ctx) })
	}
	if err != nil {
		t.Fatalf("storetest: clone the migrated template: %v", err)
	}
	return d
}

// template returns the server's migrated template database, building it on first use. A failed build is not
// remembered: the next caller tries again and reports its own error.
func (s *Server) template(ctx context.Context) (string, error) {
	s.tmplMu.Lock()
	defer s.tmplMu.Unlock()
	if s.tmpl != "" {
		return s.tmpl, nil
	}
	d, err := s.createDatabase(ctx, "tmpl_"+randHex(6), "")
	if err != nil {
		return "", err
	}
	if err := d.Apply(ctx, migrations.FS); err != nil {
		d.drop(ctx)
		return "", err
	}
	// No session may be connected to a database while it is copied, and none may change it afterwards.
	if err := s.maintenance(ctx, `SELECT format('ALTER DATABASE %I ALLOW_CONNECTIONS false', $1::text)`, d.Name); err != nil {
		d.drop(ctx)
		return "", err
	}
	// ALLOW_CONNECTIONS false keeps new sessions out but leaves the open ones (the migration session may not
	// have exited yet), and CREATE DATABASE ... TEMPLATE refuses a source with sessions (SQLSTATE 55006).
	if err := s.evictSessions(ctx, d.Name); err != nil {
		d.drop(ctx)
		return "", err
	}
	s.tmpl = d.Name
	return s.tmpl, nil
}

// evictSessions ends every session on the database db, which must already refuse connections, and returns
// when pg_stat_activity shows none. It polls until ctx ends or evictTimeout passes.
func (s *Server) evictSessions(ctx context.Context, db string) error {
	ctx, cancel := context.WithTimeout(ctx, evictTimeout)
	defer cancel()
	c, err := s.connect(ctx, "postgres", s.adminPass, "postgres")
	if err != nil {
		return err
	}
	defer c.Close(context.Background())
	for {
		if _, err := c.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, db); err != nil {
			return fmt.Errorf("evict sessions of %s: %w", db, err)
		}
		var left int
		if err := c.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, db).Scan(&left); err != nil {
			return fmt.Errorf("evict sessions of %s: %w", db, err)
		}
		if left == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("evict sessions of %s: %d still connected: %w", db, left, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// clone copies the template. CREATE DATABASE ... TEMPLATE copies everything inside the database (objects,
// owners, grants, default privileges, the revokes on pg_catalog functions, data, statistics) but not what
// belongs to the pg_database entry itself: its owner is named here, and its privileges start at the default
// again, so what the installer or a migration changes there is repeated. It returns the database whenever it
// was created, also with an error.
func (s *Server) clone(ctx context.Context, tmpl string) (*Database, error) {
	d, err := s.copyDatabase(ctx, tmpl)
	if err != nil {
		return nil, err
	}
	// Migration 0001: PUBLIC has TEMPORARY on a new database by default. The owner revokes it, as there.
	c, err := d.Owner(ctx)
	if err != nil {
		return d, err
	}
	defer c.Close(ctx)
	var revoke string
	if err := c.QueryRow(ctx, `SELECT format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database())`).Scan(&revoke); err != nil {
		return d, err
	}
	if _, err := c.Exec(ctx, revoke); err != nil {
		return d, fmt.Errorf("revoke temporary: %w", err)
	}
	return d, nil
}

func (s *Server) copyDatabase(ctx context.Context, tmpl string) (*Database, error) {
	name := "t_" + randHex(6)
	if err := s.maintenance(ctx, `SELECT format('CREATE DATABASE %I OWNER %I TEMPLATE %I', $1::text, $2::text, $3::text)`, name, OwnerRole, tmpl); err != nil {
		return nil, fmt.Errorf("create database: %w", err)
	}
	return &Database{Name: name, s: s}, nil
}

// revokeSharedChannels is the installer's second per-database step (T-2558): pg_notify, pg_logical_emit_message and
// the session-level advisory-lock functions are executable by PUBLIC, and only their owner (the bootstrap
// superuser) can revoke that. The migration role gets the one session lock the migration runner takes back.
// Run as the superuser, connected to the product database.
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

func (d *Database) revokeSharedChannels(ctx context.Context) error {
	c, err := d.Admin(ctx)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, revokeSharedChannels); err != nil {
		return fmt.Errorf("revoke cross-tenant channel functions from PUBLIC: %w", err)
	}
	var grant string
	if err := c.QueryRow(ctx, `SELECT format('GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO %I', $1::text)`, OwnerRole).Scan(&grant); err != nil {
		return err
	}
	if _, err := c.Exec(ctx, grant); err != nil {
		return fmt.Errorf("grant the migration runner its session lock: %w", err)
	}
	return nil
}

func (d *Database) revokeLargeObjects(ctx context.Context) error {
	c, err := d.Admin(ctx)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, preflight.RevokeLargeObjectsSQL); err != nil {
		return fmt.Errorf("revoke large-object functions from PUBLIC: %w", err)
	}
	return nil
}

// AppDSN connects as the runtime role. OwnerDSN connects as the migration role. AdminDSN connects as the
// superuser, for tests that must break the rules on purpose.
func (d *Database) AppDSN() string   { return d.s.dsn(RuntimeRole, d.s.appPass, d.Name) }
func (d *Database) OwnerDSN() string { return d.s.dsn(OwnerRole, d.s.ownerPass, d.Name) }
func (d *Database) AdminDSN() string { return d.s.dsn("postgres", d.s.adminPass, d.Name) }

// LoginDSN connects as an arbitrary login role of the test cluster, for tests that create one.
func (d *Database) LoginDSN(user, pass string) string { return d.s.dsn(user, pass, d.Name) }

// Owner, App and Admin open a single connection as that role. The caller closes it.
func (d *Database) Owner(ctx context.Context) (*pgx.Conn, error) {
	return d.s.connect(ctx, OwnerRole, d.s.ownerPass, d.Name)
}

// OwnerForTenant opens an owner connection whose app.tenant_id is a start-up parameter, so that a bulk fixture
// load can pass FORCE RLS for one tenant without a statement timeout. The caller closes it.
func (d *Database) OwnerForTenant(ctx context.Context, tenantID string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(d.OwnerDSN())
	if err != nil {
		return nil, err
	}
	cfg.RuntimeParams["app.tenant_id"] = tenantID
	return pgx.ConnectConfig(ctx, cfg)
}

func (d *Database) App(ctx context.Context) (*pgx.Conn, error) {
	return d.s.connect(ctx, RuntimeRole, d.s.appPass, d.Name)
}

func (d *Database) Admin(ctx context.Context) (*pgx.Conn, error) {
	return d.s.connect(ctx, "postgres", d.s.adminPass, d.Name)
}

// Migrate applies the product's embedded migrations in order, as the owner role, each file as one
// multi-statement execution, exactly as fitness-tenancy does.
func (d *Database) Migrate(t testing.TB) {
	t.Helper()
	if err := d.Apply(context.Background(), migrations.FS); err != nil {
		t.Fatal(err)
	}
}

// Apply runs every *.sql file of fsys, in name order, as the owner role. Like the server, it first runs
// the preflight (T-1128) and applies nothing when that refuses.
func (d *Database) Apply(ctx context.Context, fsys fs.FS) error {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	c, err := d.Owner(ctx)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	if _, err := preflight.Check(ctx, c); err != nil {
		return err
	}
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return err
		}
		// No arguments: pgx sends the whole file through the simple protocol, which allows many
		// statements. The file is repository content, not input.
		if _, err := c.Exec(ctx, string(b)); err != nil {
			return fmt.Errorf("migration %s: %w", n, err)
		}
		for _, stmt := range migrations.After(string(b)) {
			if _, err := c.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("migration %s (after): %w", n, err)
			}
		}
	}
	return nil
}

// ExecOwner runs one statement as the owner role, which owns every object and runs DDL in tests. The
// statement is test fixture text, never input.
func (d *Database) ExecOwner(ctx context.Context, sql string, args ...any) error {
	c, err := d.Owner(ctx)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, sql, args...)
	return err
}

// OwnerStrings runs one query as the owner role and returns the first column of every row as text.
// The statement is test fixture text, never input.
func (d *Database) OwnerStrings(ctx context.Context, sql string, args ...any) ([]string, error) {
	c, err := d.Owner(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close(ctx)
	rows, err := c.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Breach is one way a customer's DBA or installer can break the runtime/migration role split, and a
// fixture to reproduce it. Setup and Teardown are SQL fixture text run as the superuser, one statement
// each; "{db}" stands for the test database's name. Want is what the refusal must say.
type Breach struct {
	Name     string
	Setup    []string
	Teardown []string
	Want     string
}

// Breaches lists the ways the runtime role can reach privilege it must not have, including the ones that
// only work through SET ROLE (a membership WITH INHERIT FALSE) or through ownership and CREATE rather
// than the role's own attributes. Both the migration guard and store.Open must refuse every one.
func Breaches() []Breach {
	return []Breach{
		{Name: "inherits the owner", Setup: []string{`GRANT activediq_owner TO activediq_app WITH INHERIT TRUE`},
			Teardown: []string{`REVOKE activediq_owner FROM activediq_app`}, Want: "member"},
		{Name: "member of the owner WITH INHERIT FALSE", Setup: []string{`GRANT activediq_owner TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE activediq_owner FROM activediq_app`}, Want: "member"},
		{Name: "member of a superuser WITH INHERIT FALSE", Setup: []string{`CREATE ROLE adq_breach_su NOLOGIN SUPERUSER`, `GRANT adq_breach_su TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`DROP ROLE adq_breach_su`}, Want: "superuser"},
		{Name: "member of a BYPASSRLS role WITH INHERIT FALSE", Setup: []string{`CREATE ROLE adq_breach_rls NOLOGIN BYPASSRLS`, `GRANT adq_breach_rls TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`DROP ROLE adq_breach_rls`}, Want: "BYPASSRLS"},
		{Name: "member of a role that can create in public", Setup: []string{`CREATE ROLE adq_breach_cr NOLOGIN`, `GRANT CREATE ON SCHEMA public TO adq_breach_cr`, `GRANT adq_breach_cr TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE CREATE ON SCHEMA public FROM adq_breach_cr`, `DROP ROLE adq_breach_cr`}, Want: "CREATE"},
		{Name: "member of the trust-anchor reader WITH INHERIT FALSE", Setup: []string{`GRANT activediq_catrust TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE activediq_catrust FROM activediq_app`}, Want: "activediq_catrust"},
		{Name: "owns the database", Setup: []string{`ALTER DATABASE {db} OWNER TO activediq_app`},
			Teardown: []string{`ALTER DATABASE {db} OWNER TO activediq_owner`}, Want: "database"},
		{Name: "can execute lo_create through PUBLIC", Setup: []string{`GRANT EXECUTE ON FUNCTION pg_catalog.lo_create(oid) TO PUBLIC`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.lo_create(oid) FROM PUBLIC`}, Want: "large-object"},
		{Name: "can execute lo_from_bytea directly", Setup: []string{`GRANT EXECUTE ON FUNCTION pg_catalog.lo_from_bytea(oid, bytea) TO activediq_app`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.lo_from_bytea(oid, bytea) FROM activediq_app`}, Want: "large-object"},
		{Name: "member of a role that can execute lowrite WITH INHERIT FALSE", Setup: []string{`CREATE ROLE adq_breach_lo NOLOGIN`, `GRANT EXECUTE ON FUNCTION pg_catalog.lowrite(integer, bytea) TO adq_breach_lo`, `GRANT adq_breach_lo TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.lowrite(integer, bytea) FROM adq_breach_lo`, `DROP ROLE adq_breach_lo`}, Want: "large-object"},
		{Name: "has CREATE on public", Setup: []string{`GRANT CREATE ON SCHEMA public TO activediq_app`},
			Teardown: []string{`REVOKE CREATE ON SCHEMA public FROM activediq_app`}, Want: "CREATE"},
		{Name: "has TEMPORARY on the database", Setup: []string{`GRANT TEMPORARY ON DATABASE {db} TO activediq_app`},
			Teardown: []string{`REVOKE TEMPORARY ON DATABASE {db} FROM activediq_app`}, Want: "TEMPORARY"},
		{Name: "member of pg_execute_server_program WITH INHERIT FALSE", Setup: []string{`GRANT pg_execute_server_program TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE pg_execute_server_program FROM activediq_app`}, Want: "predefined"},
		{Name: "member of pg_read_server_files WITH INHERIT FALSE", Setup: []string{`GRANT pg_read_server_files TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE pg_read_server_files FROM activediq_app`}, Want: "predefined"},
		{Name: "member of pg_write_server_files WITH INHERIT FALSE", Setup: []string{`GRANT pg_write_server_files TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE pg_write_server_files FROM activediq_app`}, Want: "predefined"},
	}
}

// overloads is one DO statement that applies verb (GRANT EXECUTE ... TO / REVOKE EXECUTE ... FROM) to every
// overload of the pg_catalog function fn, so a fixture does not depend on a signature a PostgreSQL release
// changes (pg_logical_emit_message gained a flush argument in 17). fn and who are fixture literals.
func overloads(verb, preposition, fn, who string) string {
	return `DO $o$ DECLARE f record; BEGIN FOR f IN SELECT p.oid::regprocedure::text AS sig FROM pg_proc p WHERE p.pronamespace = 'pg_catalog'::regnamespace AND p.proname = '` + fn +
		`' LOOP EXECUTE format('` + verb + ` EXECUTE ON FUNCTION %s ` + preposition + ` ` + who + `', f.sig); END LOOP; END $o$`
}

// ChannelBreaches lists the ways the runtime role can still reach a cross-tenant channel function (T-2558):
// pg_notify, pg_logical_emit_message and the session-level advisory locks, through PUBLIC, directly, or through
// a role it is a member of without inheriting. store.Open and the install preflight must refuse every one. They
// are not in Breaches because migration 0001 (applied on installed systems, never edited) predates the check.
func ChannelBreaches() []Breach {
	return []Breach{
		{Name: "can execute pg_notify through PUBLIC", Setup: []string{`GRANT EXECUTE ON FUNCTION pg_catalog.pg_notify(text, text) TO PUBLIC`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.pg_notify(text, text) FROM PUBLIC`}, Want: "channel"},
		{Name: "can execute pg_logical_emit_message through PUBLIC", Setup: []string{overloads("GRANT", "TO", "pg_logical_emit_message", "PUBLIC")},
			Teardown: []string{overloads("REVOKE", "FROM", "pg_logical_emit_message", "PUBLIC")}, Want: "channel"},
		{Name: "can execute pg_logical_emit_message directly", Setup: []string{overloads("GRANT", "TO", "pg_logical_emit_message", "activediq_app")},
			Teardown: []string{overloads("REVOKE", "FROM", "pg_logical_emit_message", "activediq_app")}, Want: "channel"},
		{Name: "can execute pg_advisory_lock through PUBLIC", Setup: []string{`GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO PUBLIC`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) FROM PUBLIC`}, Want: "channel"},
		{Name: "can execute pg_try_advisory_lock_shared (two keys) directly", Setup: []string{`GRANT EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock_shared(integer, integer) TO activediq_app`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock_shared(integer, integer) FROM activediq_app`}, Want: "channel"},
		{Name: "member of a role that can execute pg_notify WITH INHERIT FALSE", Setup: []string{`CREATE ROLE adq_breach_nt NOLOGIN`, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_notify(text, text) TO adq_breach_nt`, `GRANT adq_breach_nt TO activediq_app WITH INHERIT FALSE`},
			Teardown: []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.pg_notify(text, text) FROM adq_breach_nt`, `DROP ROLE adq_breach_nt`}, Want: "channel"},
	}
}

// Break applies the breach as the superuser and registers its teardown for the end of the test, so the
// cluster-level roles and grants it touches never leak into the next test.
func (d *Database) Break(t testing.TB, b Breach) {
	t.Helper()
	if d.s.shared {
		t.Fatalf("storetest: Break changes roles and grants of the whole cluster; on the gate's shared server it reaches every package running at the same time. This package's TestMain must call storetest.MainIsolated")
	}
	ctx := context.Background()
	run := func(stmts []string) error {
		c, err := d.Admin(ctx)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		for _, s := range stmts {
			// Fixture text; the only substitution is the generated database name (t_ + hex).
			if _, err := c.Exec(ctx, strings.ReplaceAll(s, "{db}", d.Name)); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	}
	t.Cleanup(func() { _ = run(b.Teardown) })
	if err := run(b.Setup); err != nil {
		t.Fatal(err)
	}
}

// ProbeAsRole runs each statement as role (SET LOCAL ROLE, from the superuser connection, so a NOLOGIN
// role can be exercised) in one transaction that is rolled back at the end, every statement behind its
// own savepoint. It returns the SQLSTATE each statement ended with, "" for success. The statements are
// test fixture text, never input.
func (d *Database) ProbeAsRole(ctx context.Context, role string, stmts ...string) ([]string, error) {
	c, err := d.Admin(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close(ctx)
	tx, err := c.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var set string
	if err := tx.QueryRow(ctx, `SELECT format('SET LOCAL ROLE %I', $1::text)`, role).Scan(&set); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, set); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(stmts))
	for _, q := range stmts {
		if _, err := tx.Exec(ctx, `SAVEPOINT probe`); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, q)
		if err == nil {
			rows.Close()
			err = rows.Err()
		}
		code := ""
		if err != nil {
			var pe *pgconn.PgError
			if !errors.As(err, &pe) {
				return nil, err
			}
			code = pe.Code
		}
		out = append(out, code)
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT probe`); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// One returns a server of the newest configured PostgreSQL version, for a test that is not a per-version
// matrix (a spec test that runs the real handler once). It skips, or fails under CI, like EachVersion.
func One(t *testing.T) *Server {
	t.Helper()
	v := Versions()
	return start(t, v[len(v)-1])
}

// GrantChannelFunction undoes the installer's revoke of every overload of one pg_catalog function (fn, a fixture
// literal) from PUBLIC for the rest of the test: the premise a test records before showing the protection.
func GrantChannelFunction(fn string) Breach {
	return Breach{Setup: []string{overloads("GRANT", "TO", fn, "PUBLIC")}, Teardown: []string{overloads("REVOKE", "FROM", fn, "PUBLIC")}}
}
