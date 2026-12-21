package hostcheck

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP is defined over HMAC-SHA1; this is the sign-in protocol of the product, not a hash choice
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/testlab/harnessdocker"
	"github.com/skenzeriq/activediq/tools/fitness/pgharness"
)

// P6 (ADR-0002 P6, scoped by erratum E-4): the linux-oci server boots, signs in the install-time local
// administrator and reads the directory through its embedded connector while the only network it has
// reaches the lab DC and PostgreSQL.
//
// Isolation. The server shares the network namespace of a "holder" container that sits on a Docker
// `internal: true` network with only the Samba lab DC and PostgreSQL besides it, so the kernel has no route
// out. The holder gives that namespace a phantom default gateway nobody answers and runs the egress
// witness (tools/fitness/host/egress) on its interface: a dial to any other address leaves the interface
// once, is recorded with its destination, and goes nowhere. Any recorded destination fails the check.
//
// The directory read needs an embedded connector, which only the `lab` composition of cmd/server carries
// (a production build reaches a directory through a fleet tunnel), so the image is built with -tags lab.
// That tag adds the lab bootstrap and nothing to the network surface: the lab DC is the one permitted peer.

// P6Step names, in the order they run.
const (
	P6Isolation = "isolation"
	P6Lab       = "lab"
	P6Postgres  = "postgres"
	P6Build     = "build"
	P6Boot      = "boot"
	P6SignIn    = "sign-in"
	P6Read      = "directory-read"
	P6Egress    = "egress"
)

// alpineImage is the digest-pinned image the holder and the control probe run (busybox ip and wget; nothing
// from it is shipped). It is the PostgreSQL alpine image the other fitness checks already pin.
const alpineImage = "postgres:16-alpine@sha256:16bc17c64a573ef34162af9298258d1aec548232985b33ed7b1eac33ba35c229"

// P6Error is a failure of one step.
type P6Error struct {
	Step string
	Err  error
}

func (e *P6Error) Error() string { return fmt.Sprintf("P6 FAIL step=%s: %v", e.Step, e.Err) }
func (e *P6Error) Unwrap() error { return e.Err }

// P6Options configures a run.
type P6Options struct {
	Repo string
	// FixtureDial wraps the server image with a launcher that dials this host:port while the server boots.
	FixtureDial string
	// PG is the PostgreSQL major (default 16).
	PG  string
	Log func(string, ...any)
}

type p6run struct {
	o     P6Options
	log   func(string, ...any)
	nonce string
	net   string
	down  p6teardown
}

// cleanup tears the run down. A stopped run (ctx done) removes its network and what is on it first: it may
// be killed before the rest is gone.
func (r *p6run) cleanup(ctx context.Context) {
	var first func()
	if ctx.Err() != nil {
		first = func() { removeP6Network(context.Background(), p6CLI, r.net) }
	}
	r.down.run(first)
}

func (r *p6run) defer_(f func()) { r.down.add(f) }

func (r *p6run) removeContainer(id string) {
	r.defer_(func() { _, _ = docker(context.Background(), nil, "rm", "-f", "-v", id) })
}

var labPassword = func() string {
	b := make([]byte, 14)
	_, _ = rand.Read(b)
	return "Lab-" + hex.EncodeToString(b) + "-aA1!"
}

// P6 runs the check. A nil result means every step passed and nothing left the namespace.
func P6(ctx context.Context, o P6Options) *P6Error {
	r := &p6run{o: o, log: o.Log, nonce: strconv.FormatInt(time.Now().UnixNano(), 36)}
	if r.log == nil {
		r.log = func(string, ...any) {}
	}
	if o.PG == "" {
		o.PG = "16"
	}
	fail := func(step string, err error) *P6Error {
		e := &P6Error{Step: step, Err: err}
		r.log("%s", e.Error())
		return e
	}
	okf := func(step, f string, a ...any) { r.log("P6 ok   step=%s %s", step, fmt.Sprintf(f, a...)) }

	// ---- network: internal, with a control probe that proves it has no way out.
	harnessdocker.Reap() // containers, then networks and volumes, a killed earlier run left behind
	reapP6(ctx, p6CLI, harnessdocker.OwnerAlive, time.Now())
	r.net = p6NetPrefix + r.nonce
	// As soon as the run is told to stop, not only when the step in hand returns.
	stopped := context.AfterFunc(ctx, func() { r.cleanup(ctx) })
	defer func() { stopped(); r.cleanup(ctx) }()
	if _, err := docker(ctx, nil, append(append([]string{"network", "create", "--internal"}, p6OwnerArgs()...), r.net)...); err != nil {
		return fail(P6Isolation, err)
	}
	r.defer_(func() { _, _ = docker(context.Background(), nil, "network", "rm", r.net) })
	sub, err := docker(ctx, nil, "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", r.net)
	if err != nil {
		return fail(P6Isolation, err)
	}
	prefix, err := netip.ParsePrefix(strings.Fields(sub + " x")[0])
	if err != nil || !prefix.Addr().Is4() {
		return fail(P6Isolation, fmt.Errorf("network %s has no IPv4 subnet (%q)", r.net, strings.TrimSpace(sub)))
	}
	if out, err := docker(ctx, nil, "run", "--rm", "--network", r.net, alpineImage, "wget", "-q", "-T", "3", "-O", "/dev/null", "http://1.1.1.1/"); err == nil {
		return fail(P6Isolation, fmt.Errorf("a control container on the network reached 1.1.1.1: %s", out))
	}
	okf(P6Isolation, "network %s (%s) is internal: a control container cannot reach 1.1.1.1", r.net, prefix)
	base := prefix.Masked().Addr()
	at := func(n int) netip.Addr {
		a := base
		for i := 0; i < n; i++ {
			a = a.Next()
		}
		return a
	}
	dcIP, holderIP, phantom := at(2), at(4), at(250)

	// ---- the lab DC: a throw-away Samba AD with per-run credentials, on the internal network only.
	dc, ca, svcPW, err := r.startDC(ctx, dcIP)
	if err != nil {
		return fail(P6Lab, err)
	}
	okf(P6Lab, "Samba lab DC up at %s, LDAPS answered, service account bound (credentials generated for this run)", dcIP)

	// ---- PostgreSQL, migrations applied from the host, then attached to the internal network.
	pg, err := pgharness.StartServer(ctx, o.PG, nil)
	if err != nil {
		return fail(P6Postgres, err)
	}
	r.defer_(pg.Stop)
	ms, ps, err := pgharness.ListMigrations(filepath.Join(o.Repo, "migrations"))
	if err != nil || len(ms) == 0 {
		return fail(P6Postgres, fmt.Errorf("cannot list the migrations: %v (found %d)", err, len(ms)))
	}
	if len(ps) > 0 {
		// Numbering is another gate's concern (the migration fitness checks); P6 needs the files in order.
		r.log("P6 note step=%s %d migration naming problem(s) ignored here: %v", P6Postgres, len(ps), ps)
	}
	db, err := pg.NewDatabase(ctx)
	if err != nil {
		return fail(P6Postgres, err)
	}
	r.defer_(func() { db.Drop(context.Background()) })
	if err := ApplyMigrations(ctx, db, ms); err != nil {
		return fail(P6Postgres, err)
	}
	pgIP := at(3)
	if _, err := docker(ctx, nil, "network", "connect", "--ip", pgIP.String(), r.net, pg.ID()); err != nil {
		return fail(P6Postgres, err)
	}
	pgCA, err := r.pgTLS(ctx, pg, pgIP)
	if err != nil {
		return fail(P6Postgres, err)
	}
	okf(P6Postgres, "PostgreSQL %s at %s, %d migrations applied, TLS on (the server verifies it: sslmode=verify-full against a per-run CA)", o.PG, pgIP, len(ms))

	// ---- image: the lab composition of the linux-oci server (the embedded connector), optionally wrapped by the fixture.
	tag := "activediq-p6-" + r.nonce
	start := time.Now()
	if err := BuildImageTags(ctx, o.Repo, tag, "amd64", "lab", map[string]string{"io.skenzeriq.activediq.profile": "linux-oci"}); err != nil {
		return fail(P6Build, err)
	}
	r.defer_(func() { _, _ = docker(context.Background(), nil, "rmi", "-f", tag) })
	if o.FixtureDial != "" {
		if tag, err = r.wrapFixture(ctx, tag); err != nil {
			return fail(P6Build, err)
		}
	}
	okf(P6Build, "linux-oci server image (lab composition) built in %s", time.Since(start).Round(time.Millisecond))

	// ---- the holder: the network namespace the server lives in, plus the witness.
	holder, err := r.startHolder(ctx, holderIP, phantom, dcIP, pgIP)
	if err != nil {
		return fail(P6Isolation, err)
	}
	okf(P6Isolation, "holder %s at %s; the server's only routes: %s and %s (egress witness running, default gateway %s answers nobody)", holder[:12], holderIP, dcIP, pgIP, phantom)

	// ---- boot.
	kek, kekDone, err := provisionKEK(ctx, tag)
	r.defer_(kekDone)
	if err != nil {
		return fail(P6Boot, err)
	}
	tlsVol := "p6-tls-" + r.nonce
	r.defer_(func() { _, _ = docker(context.Background(), nil, "volume", "rm", "-f", tlsVol) })
	if err := createP6Volume(ctx, tlsVol); err != nil {
		return fail(P6Boot, err)
	}
	caDir, err := os.MkdirTemp("", "p6-ca-")
	if err != nil {
		return fail(P6Boot, err)
	}
	r.defer_(func() { _ = os.RemoveAll(caDir) })
	if err := os.Chmod(caDir, 0o755); err != nil {
		return fail(P6Boot, err)
	}
	for name, pem := range map[string][]byte{"ca.pem": ca, "pgca.pem": pgCA} {
		if err := os.WriteFile(filepath.Join(caDir, name), pem, 0o644); err != nil { //nolint:gosec // a public CA certificate the container must read as uid 10001
			return fail(P6Boot, err)
		}
	}
	const apiPort = 8443
	env := append([]string{
		"ACTIVEDIQ_DATABASE_DSN=" + strings.Replace(db.AppDSNAt(fmt.Sprintf("%s:5432", pgIP)), "sslmode=disable", "sslmode=verify-full sslrootcert=/lab/pgca.pem", 1),
		fmt.Sprintf("ACTIVEDIQ_API_ADDR=0.0.0.0:%d", apiPort),
		"ACTIVEDIQ_API_TLS_DIR=" + tlsMount,
		fmt.Sprintf("ACTIVEDIQ_PUBLIC_URL=https://localhost:%d", apiPort),
		"LAB_LDAPS_HOST=" + dcIP.String(), "LAB_LDAPS_PORT=636", "LAB_TLS_NAME=dc1.lab.activediq.test",
		"LAB_SVC_PASSWORD=" + svcPW, "LAB_CA=/lab/ca.pem",
	}, kek.env...)
	common := append([]string{"--tmpfs", "/tmp:rw,mode=0700,uid=10001,gid=10001", "--user", fmt.Sprintf("%d:%d", serviceUID, serviceUID), "-v", tlsVol + ":" + tlsMount, "-v", caDir + ":/lab:ro"}, kek.mounts()...)
	common = append(common, harnessdocker.RunArgs()...) // the server shares the holder's namespace, not the network's list
	if o.FixtureDial != "" {
		env = append(env, "P6_FIXTURE_DIAL="+o.FixtureDial)
	}
	// The object is created before the server starts: universal search answers from the inventory (ADR-0011
	// rule 2), which the server fills by the sync it queues at start-up, so the read below proves the whole path.
	sam := "p6u" + randomHex(4)
	if out, err := docker(ctx, nil, "exec", dc, "samba-tool", "user", "create", sam, "--random-password", "--userou=OU=Managed"); err != nil {
		return fail(P6Read, fmt.Errorf("creating %s on the lab DC: %v %s", sam, err, out))
	}
	c, err := runServerOn(ctx, "container:"+holder, tag, env, common...)
	if err != nil {
		return fail(P6Boot, err)
	}
	r.defer_(c.rm)
	addr := fmt.Sprintf("%s:%d", holderIP, apiPort)
	if err := waitListen(ctx, c, addr, 3*time.Minute); err != nil {
		return fail(P6Boot, fmt.Errorf("%v\n%s\n%s", err, redact(combinedLogs(ctx, c), svcPW), r.diagnose(ctx, holder, dcIP, pgIP)))
	}
	roots, err := serverRoots(ctx, c)
	if err != nil {
		return fail(P6Boot, err)
	}
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "localhost"}}}
	if err := waitReady(roots, addr, 60*time.Second); err != nil && !strings.Contains(err.Error(), "x509") {
		return fail(P6Boot, fmt.Errorf("%v\n%s", err, redact(combinedLogs(ctx, c), svcPW)))
	}
	if err := CheckReady(cl, "https://"+addr+healthReadyPath); err != nil {
		return fail(P6Boot, fmt.Errorf("%v\n%s", err, redact(combinedLogs(ctx, c), svcPW)))
	}
	okf(P6Boot, "listening on %s, %s answers ready; the lab connection activated at start-up", addr, healthReadyPath)

	// ---- sign in the install-time local administrator.
	user := "p6-admin-" + r.nonce
	pw := "pw-" + randomHex(12)
	seed, err := initLocal(ctx, tag, "container:"+holder, env, common, user, pw)
	if err != nil {
		return fail(P6SignIn, err)
	}
	session, err := signIn(cl, "https://"+addr, user, pw, seed)
	if err != nil {
		return fail(P6SignIn, fmt.Errorf("%v\n%s", err, redact(combinedLogs(ctx, c), svcPW)))
	}
	okf(P6SignIn, "local administrator %q created by `account init-local` (TOTP enrolled) and signed in: password step 204, second factor 204, session cookie issued", user)

	// ---- one directory read through the embedded connector, for an object created on the DC just now.
	n, err := directoryRead(ctx, cl, "https://"+addr, session, sam)
	if err != nil {
		return fail(P6Read, fmt.Errorf("%v\n%s", err, redact(combinedLogs(ctx, c), svcPW)))
	}
	okf(P6Read, "POST /api/v1/directory/search q=%s answered %d item(s), including the user created on the DC a moment ago", sam, n)

	// ---- the verdict on the network.
	time.Sleep(time.Second)
	attempts := r.egress(ctx, holder)
	if len(attempts) > 0 {
		for _, a := range attempts {
			r.log("P6 REFUSED outbound connection from the server: %s", a)
		}
		return fail(P6Egress, fmt.Errorf("the server tried to reach %d address(es) other than the lab DC (%s) and PostgreSQL (%s): %s", len(attempts), dcIP, pgIP, strings.Join(attempts, "; ")))
	}
	okf(P6Egress, "no outbound connection other than the lab DC %s and PostgreSQL %s was attempted", dcIP, pgIP)
	return nil
}

// pgTLS turns TLS on in the running PostgreSQL with a per-run CA and a certificate for ip, because the server
// refuses a remote database it cannot verify. It returns the CA certificate (PEM).
func (r *p6run) pgTLS(ctx context.Context, pg *pgharness.Server, ip netip.Addr) ([]byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "p6 postgres CA (per run)"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	srvTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "postgres"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.IP(ip.AsSlice())}}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string][]byte{
		"server.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		mode := int64(0o644)
		if name == "server.key" {
			mode = 0o600
		}
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body)), Uid: 70, Gid: 70})
		_, _ = tw.Write(body)
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if _, err := docker(ctx, &buf, "cp", "-", pg.ID()+":/tmp"); err != nil {
		return nil, err
	}
	if _, err := docker(ctx, nil, "exec", "-u", "root", pg.ID(), "sh", "-c", "chown postgres:postgres /tmp/server.crt /tmp/server.key && chmod 600 /tmp/server.key"); err != nil {
		return nil, err
	}
	c, err := pg.ConnectAdmin(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close(ctx)
	for _, q := range []string{`ALTER SYSTEM SET ssl_cert_file = '/tmp/server.crt'`, `ALTER SYSTEM SET ssl_key_file = '/tmp/server.key'`, `ALTER SYSTEM SET ssl = on`, `SELECT pg_reload_conf()`} {
		if _, err := c.Exec(ctx, q); err != nil {
			return nil, fmt.Errorf("%s: %w", q, err)
		}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), nil
}

func redact(s string, secrets ...string) string {
	for _, x := range secrets {
		if x != "" {
			s = strings.ReplaceAll(s, x, "<redacted>")
		}
	}
	return s
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// startDC builds the lab image, provisions and seeds the small tier into fresh volumes with no network, then
// serves it on the internal network at ip. It returns the container, the lab CA and the service password.
func (r *p6run) startDC(ctx context.Context, ip netip.Addr) (id string, ca []byte, svcPW string, err error) {
	img := "activediq-p6-dc:" + r.nonce
	if _, err = docker(ctx, nil, "build", "-q", "-t", img, "-f", filepath.Join(r.o.Repo, "lab/samba/Dockerfile"), filepath.Join(r.o.Repo, "lab")); err != nil {
		return "", nil, "", err
	}
	r.defer_(func() { _, _ = docker(context.Background(), nil, "rmi", "-f", img) })
	state, snap := "p6-dc-state-"+r.nonce, "p6-dc-snap-"+r.nonce
	r.defer_(func() { _, _ = docker(context.Background(), nil, "volume", "rm", "-f", state, snap) })
	for _, v := range []string{state, snap} {
		if err = createP6Volume(ctx, v); err != nil {
			return "", nil, "", err
		}
	}
	svcPW = labPassword()
	envs := []string{"-e", "LAB_TIER=small", "-e", "LAB_ADMIN_PASSWORD=" + labPassword(), "-e", "LAB_USER_PASSWORD=" + labPassword(), "-e", "LAB_SVC_PASSWORD=" + svcPW, "-e", "LAB_SEED_VERSION=p6-" + r.nonce,
		// A throwaway DC: no fsync per write, as in lab/docker-compose.yml (a slow disk takes ~0.6 s for one).
		"-e", "TDB_NO_FSYNC=1"}
	vols := []string{"-v", state + ":/var/lib/samba", "-v", snap + ":/snapshots"}
	// The seed script binds over ldaps://dc1.lab.activediq.test, so that name must resolve to the container itself.
	initArgs := append(append([]string{"run", "--rm", "--network", "none", "--hostname", "dc1.lab.activediq.test", "--add-host", "dc1.lab.activediq.test:127.0.0.1", "--cap-add", "SYS_ADMIN"}, append(vols, envs...)...), img, "init")
	if out, e := docker(ctx, nil, initArgs...); e != nil {
		return "", nil, "", fmt.Errorf("provisioning the lab DC: %v %s", e, redact(out, svcPW))
	}
	runArgs := append(append([]string{"run", "-d", "--network", r.net, "--ip", ip.String(), "--hostname", "dc1.lab.activediq.test", "--domainname", "lab.activediq.test", "--cap-add", "SYS_ADMIN"}, append(harnessdocker.RunArgs(), append(vols, envs...)...)...), img, "serve")
	out, e := docker(ctx, nil, runArgs...)
	if e != nil {
		return "", nil, "", e
	}
	id = strings.TrimSpace(out)
	r.removeContainer(id)
	deadline := time.Now().Add(6 * time.Minute)
	for {
		_, e := docker(ctx, nil, "exec", id, "/usr/local/bin/lab-entrypoint", "healthcheck")
		if e == nil {
			break
		}
		if ctx.Err() != nil {
			return "", nil, "", ctx.Err()
		}
		if time.Now().After(deadline) {
			logs, _ := docker(ctx, nil, "logs", "--tail", "15", id)
			return "", nil, "", fmt.Errorf("the lab DC did not answer an LDAPS bind within 6 minutes (%v); its log:\n%s", e, redact(logs, svcPW))
		}
		time.Sleep(2 * time.Second)
	}
	b, e := exec.CommandContext(ctx, "docker", "exec", id, "cat", "/var/lib/samba/lab-tls/ca.pem").Output()
	if e != nil {
		return "", nil, "", fmt.Errorf("reading the lab CA: %v", e)
	}
	return id, b, svcPW, nil
}

// startHolder starts the container that owns the server's network namespace and the egress witness.
func (r *p6run) startHolder(ctx context.Context, ip, phantom, dc, pg netip.Addr) (string, error) {
	dir, err := os.MkdirTemp("", "p6-witness-")
	if err != nil {
		return "", err
	}
	r.defer_(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		return "", err
	}
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", filepath.Join(dir, "egresswitness"), "./tools/fitness/host/egresswitness")
	build.Dir = r.o.Repo
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if b, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("building the egress witness: %v: %s", err, b)
	}
	script := fmt.Sprintf("ip route add default via %[1]s dev eth0 onlink && arp -s %[1]s 02:00:00:00:fe:fe && exec /w/egresswitness -iface eth0 -allow %[2]s,%[3]s", phantom, dc, pg)
	hargs := append([]string{"run", "-d", "--network", r.net, "--ip", ip.String(), "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW"}, harnessdocker.RunArgs()...)
	out, err := docker(ctx, nil, append(hargs, "-v", dir+":/w:ro", "--entrypoint", "sh", alpineImage, "-c", script)...)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(out)
	r.removeContainer(id)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		logs := dockerLogs(ctx, id)
		if strings.Contains(logs, "WITNESS-READY") {
			return id, nil
		}
		if st, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Running}}", id); strings.TrimSpace(st) != "true" {
			return "", fmt.Errorf("the holder exited: %s", logs)
		}
	}
	return "", fmt.Errorf("the egress witness did not start")
}

func dockerLogs(ctx context.Context, id string) string {
	b, _ := exec.CommandContext(ctx, "docker", "logs", id).CombinedOutput()
	return string(b)
}

// diagnose says what the server's namespace can reach and what the witness saw, for a failed boot.
func (r *p6run) diagnose(ctx context.Context, holder string, dc, pg netip.Addr) string {
	var b strings.Builder
	for _, t := range []string{dc.String() + " 636", pg.String() + " 5432"} {
		out, err := docker(ctx, nil, "run", "--rm", "--network", "container:"+holder, "--entrypoint", "sh", alpineImage, "-c", "nc -z -w 3 "+t+" && echo open || echo closed")
		b.WriteString(fmt.Sprintf("diagnose: from the server's network, %s: %s %v\n", t, strings.TrimSpace(out), err))
	}
	b.WriteString("diagnose: witness log:\n" + dockerLogs(ctx, holder))
	return b.String()
}

// egress lists what the witness recorded.
func (r *p6run) egress(ctx context.Context, holder string) []string {
	logs := dockerLogs(ctx, holder)
	var out []string
	for _, l := range strings.Split(logs, "\n") {
		if a, ok := strings.CutPrefix(strings.TrimSpace(l), "EGRESS "); ok {
			out = append(out, a)
		}
	}
	return out
}

// wrapFixture layers the p6dialer launcher over the server image: the fixture build that dials an outside
// address during boot.
func (r *p6run) wrapFixture(ctx context.Context, tag string) (string, error) {
	dir, err := os.MkdirTemp("", "p6-fixture-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", filepath.Join(dir, "dialer"), "./tools/fitness/host/p6dialer")
	build.Dir = r.o.Repo
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if b, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("building the fixture launcher: %v: %s", err, b)
	}
	df := fmt.Sprintf("FROM %s\nCOPY --chown=10001:10001 --chmod=0755 dialer /dialer\nENTRYPOINT [\"/dialer\"]\n", tag)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(df), 0o600); err != nil {
		return "", err
	}
	ft := tag + "-fixture"
	if _, err := docker(ctx, nil, "build", "-q", "-t", ft, dir); err != nil {
		return "", err
	}
	r.defer_(func() { _, _ = docker(context.Background(), nil, "rmi", "-f", ft) })
	return ft, nil
}

var setupKeyRE = regexp.MustCompile(`setup key: ([A-Z2-7]+)\n`)

// initLocal runs the product's `account init-local` on the server's Docker network: the password goes in
// on stdin, the TOTP setup key comes back, and its current code confirms the enrolment.
func initLocal(ctx context.Context, tag, network string, env, common []string, user, pw string, flags ...string) (string, error) {
	args := []string{"run", "--rm", "-i", "--network", network, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"}
	args = append(args, common...)
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, tag, "account", "init-local", "--username", user)
	args = append(args, flags...)
	cmd := exec.CommandContext(ctx, "docker", args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	outp, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	var errb strings.Builder
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		return "", err
	}
	_, _ = io.WriteString(in, pw+"\n")
	var seen strings.Builder
	var seed string
	rd := bufio.NewReader(outp)
	for seed == "" {
		line, err := rd.ReadString('\n')
		seen.WriteString(line)
		if m := setupKeyRE.FindStringSubmatch(seen.String()); m != nil {
			seed = m[1]
			break
		}
		if err != nil {
			break
		}
	}
	if seed != "" {
		code, _ := totp(seed, time.Now().Unix()/30)
		_, _ = io.WriteString(in, code+"\n")
	}
	_ = in.Close()
	rest, _ := io.ReadAll(rd)
	seen.Write(rest)
	werr := cmd.Wait()
	if seed == "" || werr != nil || !strings.Contains(seen.String(), "Authenticator confirmed") {
		return "", fmt.Errorf("account init-local failed (%v): %s %s", werr, setupKeyRE.ReplaceAllString(seen.String(), "setup key: <redacted>\n"), strings.TrimSpace(errb.String()))
	}
	return seed, nil
}

// totp is RFC 6238 (30 s, 6 digits, SHA-1) for a base32 seed at the given time step.
func totp(seedB32 string, step int64) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(seedB32))
	if err != nil {
		return "", err
	}
	m := hmac.New(sha1.New, key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	m.Write(b[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	v := (binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", v), nil
}

const sessionCookie = "__Host-adiq_session"

func postJSON(cl *http.Client, url, cookie string, body any) (*http.Response, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	r, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_ = r.Body.Close()
	return r, nil
}

// signIn is the product's two sign-in steps (break-glass password, then TOTP) and returns the session cookie
// (name=value). Enrolment spent the current TOTP step, so the next one is presented.
func signIn(cl *http.Client, base, user, pw, seed string) (string, error) {
	r, err := postJSON(cl, base+"/api/v1/auth/break-glass/password", "", map[string]string{"username": user, "password": pw})
	if err != nil {
		return "", err
	}
	if r.StatusCode != http.StatusNoContent || len(r.Cookies()) == 0 {
		return "", fmt.Errorf("the password step answered %d, want 204 with a pending cookie", r.StatusCode)
	}
	pending := r.Cookies()[0].Name + "=" + r.Cookies()[0].Value
	code, err := totp(seed, time.Now().Unix()/30+1)
	if err != nil {
		return "", err
	}
	r, err = postJSON(cl, base+"/api/v1/auth/second-factor/totp/verify", pending, map[string]string{"code": code})
	if err != nil {
		return "", err
	}
	for _, c := range r.Cookies() {
		if c.Name == sessionCookie && r.StatusCode == http.StatusNoContent {
			return c.Name + "=" + c.Value, nil
		}
	}
	return "", fmt.Errorf("the second-factor step answered %d without a session cookie", r.StatusCode)
}

// csrfToken asks for the session's CSRF header and value, which every mutation carries.
func csrfToken(cl *http.Client, base, session string) (string, string, error) {
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/auth/csrf", nil)
	req.Header.Set("Cookie", session)
	r, err := cl.Do(req)
	if err != nil {
		return "", "", err
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("the CSRF value request answered %d: %s", r.StatusCode, strings.TrimSpace(string(body)))
	}
	var csrf struct {
		Header string `json:"header"`
		Value  string `json:"value"`
	}
	if err := json.Unmarshal(body, &csrf); err != nil || csrf.Header == "" || csrf.Value == "" {
		return "", "", fmt.Errorf("the CSRF value answer is not {header,value}")
	}
	return csrf.Header, csrf.Value, nil
}

// directoryRead runs the universal search as the signed-in administrator and returns the number of user hits,
// which must include sam. The inventory fills by the start-up sync, so the read is retried for a while.
func directoryRead(ctx context.Context, cl *http.Client, base, session, sam string) (int, error) {
	payload, _ := json.Marshal(map[string]any{"q": sam, "type": "users"})
	header, value, err := csrfToken(cl, base, session)
	if err != nil {
		return 0, err
	}
	var body []byte
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/directory/search", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", session)
		req.Header.Set(header, value)
		r, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		body, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("the directory read answered %d: %s", r.StatusCode, strings.TrimSpace(string(body)))
		}
		var v struct {
			Groups []struct {
				Items []json.RawMessage `json:"items"`
			} `json:"groups"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			return 0, fmt.Errorf("the directory read answered a body that is not {groups:[…]}: %v", err)
		}
		n := 0
		for _, g := range v.Groups {
			n += len(g.Items)
		}
		if n > 0 && strings.Contains(string(body), sam) {
			return n, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("the directory read did not list %s: %s", sam, strings.TrimSpace(string(body)))
		}
	}
}
