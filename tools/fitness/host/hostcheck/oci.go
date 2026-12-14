package hostcheck

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/server"
	"github.com/skenzeriq/activediq/tools/fitness/pgharness"
)

const (
	imageDockerfile = "packaging/linux-oci/Dockerfile.server"
	tlsMount        = "/var/lib/activediq/tls"
	serviceUID      = 10001
	// kekState holds the passphrase keystore (kek/, 0700) and the passphrase file (pass, 0600) the booted
	// server needs: it has no default custody model, so a boot without them exits before it opens anything.
	kekState = "/var/lib/activediq/kekstate"
)

// kekKit is the KEK volume and the settings that point a server at it.
type kekKit struct {
	vol string
	env []string
}

// mounts returns the docker arguments that attach the KEK volume.
func (k kekKit) mounts() []string { return []string{"-v", k.vol + ":" + kekState} }

// provisionKEK creates the volume, places the passphrase file and keystore directory with the service's
// ownership and modes (a tar stream copied into a created container keeps the header's uid and mode), and
// runs the product's own `kek init`. Nothing here is a fixture of the product: it is what an installer does.
func provisionKEK(ctx context.Context, tag string) (kekKit, func(), error) {
	var k kekKit
	k.vol = "host-proof-kek-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	cleanup := func() { _, _ = docker(context.Background(), nil, "volume", "rm", "-f", k.vol) }
	k.env = []string{
		server.EnvKEKProvider + "=passphrase",
		server.EnvKEKDir + "=" + kekState + "/kek",
		server.EnvKEKPassphraseFile + "=" + kekState + "/pass",
	}
	pass := make([]byte, 24)
	if _, err := rand.Read(pass); err != nil {
		return k, cleanup, err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "kek/", Typeflag: tar.TypeDir, Mode: 0o700, Uid: serviceUID, Gid: serviceUID})
	body := []byte(hex.EncodeToString(pass))
	_ = tw.WriteHeader(&tar.Header{Name: "pass", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body)), Uid: serviceUID, Gid: serviceUID})
	_, _ = tw.Write(body)
	if err := tw.Close(); err != nil {
		return k, cleanup, err
	}
	if _, err := docker(ctx, nil, "volume", "create", k.vol); err != nil {
		return k, cleanup, err
	}
	plat, err := docker(ctx, nil, "image", "inspect", "-f", "{{.Os}}/{{.Architecture}}", tag)
	if err != nil {
		return k, cleanup, err
	}
	plat = strings.TrimSpace(plat) // the image's own platform, so a foreign-architecture image is not refused
	id, err := docker(ctx, nil, "create", "--platform", plat, "-v", k.vol+":"+kekState, tag)
	if err != nil {
		return k, cleanup, err
	}
	id = strings.TrimSpace(id)
	defer func() { _, _ = docker(context.Background(), nil, "rm", "-f", "-v", id) }()
	if _, err := docker(ctx, &buf, "cp", "-", id+":"+kekState); err != nil {
		return k, cleanup, err
	}
	args := []string{"run", "--rm", "--platform", plat, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", fmt.Sprintf("%d:%d", serviceUID, serviceUID), "-v", k.vol + ":" + kekState}
	for _, e := range k.env {
		args = append(args, "-e", e)
	}
	args = append(args, tag, "kek", "init")
	if _, err := docker(ctx, nil, args...); err != nil {
		return k, cleanup, fmt.Errorf("kek init: %v", err)
	}
	return k, cleanup, nil
}

func docker(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("docker %s: %v: %s", strings.Join(args[:min(2, len(args))], " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// uniqueVolume names a scratch Docker volume so that no other run on the same Docker host (a concurrent
// verify, or a volume a crashed run left behind) can share it. A volume named after the port was shared when two
// runs drew the same ephemeral port, and the second server then met a sealed TLS key from a different KEK
// (keys: UnwrapFailed).
func uniqueVolume(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + hex.EncodeToString(b[:])
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// BuildImage builds cmd/server and cmd/migration-parser for linux/amd64 (static, no cgo) and the scratch image from packaging/linux-oci.
func BuildImage(ctx context.Context, repo, tag string) error {
	return BuildImageFor(ctx, repo, tag, "amd64", nil)
}

// BuildImageFor builds cmd/server and cmd/migration-parser for linux/<arch> (static, no cgo, -trimpath) and
// the scratch image from packaging/linux-oci for that platform. The Dockerfile has no RUN step, so an image for a foreign
// architecture builds on any host without emulation. labels are added to the image. Each binary's ELF
// machine is checked against arch, so an image labelled arm64 cannot hold an amd64 binary.
func BuildImageFor(ctx context.Context, repo, tag, arch string, labels map[string]string) error {
	return BuildImageTags(ctx, repo, tag, arch, "", labels)
}

// BuildImageTags is BuildImageFor with Go build tags (P6 builds the `lab` composition, the only one that
// embeds a connector).
func BuildImageTags(ctx context.Context, repo, tag, arch, goTags string, labels map[string]string) error {
	dir, err := os.MkdirTemp("", "host-image-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, b := range []struct{ name, pkg string }{{"server", "./cmd/server"}, {"migration-parser", "./cmd/migration-parser"}} {
		bin := filepath.Join(dir, b.name)
		bargs := []string{"build", "-trimpath"}
		if goTags != "" {
			bargs = append(bargs, "-tags", goTags)
		}
		build := exec.CommandContext(ctx, "go", append(bargs, "-o", bin, b.pkg)...)
		build.Dir = repo
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
		if out, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("go build %s (linux/%s): %v: %s", b.pkg, arch, err, out)
		}
		if err := checkELFArch(bin, arch); err != nil {
			return err
		}
	}
	df, err := os.ReadFile(filepath.Join(repo, imageDockerfile))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), df, 0o600); err != nil {
		return err
	}
	if err := stageCABundle(repo, dir); err != nil {
		return err
	}
	for _, d := range []string{"tls", "blobs"} { // the empty directories the Dockerfile copies, owned by the service uid
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			return err
		}
	}
	args := []string{"build", "-q", "--platform", "linux/" + arch, "-t", tag}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--label", k+"="+labels[k])
	}
	if _, err = docker(ctx, nil, append(args, dir)...); err != nil {
		return err
	}
	got, err := docker(ctx, nil, "image", "inspect", "-f", "{{.Os}}/{{.Architecture}}", tag)
	if err != nil {
		return err
	}
	if strings.TrimSpace(got) != "linux/"+arch {
		return fmt.Errorf("the image %s is %s, want linux/%s", tag, strings.TrimSpace(got), arch)
	}
	return nil
}

const (
	caBundle = "packaging/linux-oci/cacert.pem"
	caPin    = "packaging/linux-oci/cacert.pem.pin"
)

// stageCABundle copies the pinned root bundle into the build context the Dockerfile reads, after checking that its
// SHA-256 is the one in the pin file. A bundle edited or refreshed without the pin fails the build, so the image
// never carries a root set nobody recorded (M2a-F5 S4, licence register: Mozilla root CA bundle).
func stageCABundle(repo, ctxDir string) error {
	pin, err := os.ReadFile(filepath.Join(repo, caPin))
	if err != nil {
		return err
	}
	want := ""
	for _, l := range strings.Split(string(pin), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "sha256" {
			want = f[1]
		}
	}
	if len(want) != 64 {
		return fmt.Errorf("%s has no 'sha256 <64 hex>' line", caPin)
	}
	b, err := os.ReadFile(filepath.Join(repo, caBundle))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("%s has SHA-256 %s, the pin %s says %s", caBundle, got, caPin, want)
	}
	return os.WriteFile(filepath.Join(ctxDir, "cacert.pem"), b, 0o644)
}

// checkELFArch opens the built binary and fails when its machine is not the one arch names.
func checkELFArch(path, arch string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("the built binary is not an ELF binary: %v", err)
	}
	defer f.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]
	if want == 0 {
		return fmt.Errorf("unsupported architecture %q (want amd64 or arm64)", arch)
	}
	if f.Machine != want {
		return fmt.Errorf("the built binary is %s, want %s", f.Machine, want)
	}
	return nil
}

type container struct{ id string }

func (c *container) rm() {
	if c.id != "" {
		_, _ = docker(context.Background(), nil, "rm", "-f", "-v", c.id)
	}
}

func runServer(ctx context.Context, tag string, env []string, extra ...string) (*container, error) {
	return runServerOn(ctx, "host", tag, env, extra...)
}

// runServerOn is runServer on the named network (P6 joins the network namespace of its holder container).
func runServerOn(ctx context.Context, network, tag string, env []string, extra ...string) (*container, error) {
	args := []string{"run", "-d", "--network", network, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"}
	args = append(args, extra...)
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, tag)
	out, err := docker(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	return &container{id: strings.TrimSpace(out)}, nil
}

// runOnce runs one command of the image to completion with the same hardening as runServer and returns its
// combined output; a non-zero exit is an error.
func runOnce(ctx context.Context, tag string, env, extra []string, cmd ...string) (string, error) {
	args := []string{"run", "--rm", "--network", "host", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"}
	args = append(args, extra...)
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, tag)
	args = append(args, cmd...)
	return docker(ctx, nil, args...)
}

func waitExit(ctx context.Context, c *container, d time.Duration) (code int, logs string, exited bool) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		out, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", c.id)
		f := strings.Fields(out)
		if len(f) == 2 && f[0] == "false" {
			n, _ := strconv.Atoi(f[1])
			return n, "", true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return 0, "", false
}

func combinedLogs(ctx context.Context, c *container) string {
	cmd := exec.CommandContext(ctx, "docker", "logs", c.id)
	b, _ := cmd.CombinedOutput()
	return string(b)
}

// CollectOCI boots the real server and returns what it observed. pg is a running PostgreSQL harness.
func CollectOCI(ctx context.Context, repo string, pg *pgharness.Server, log func(string, ...any)) (Observation, error) {
	o := Observation{Profile: "linux-oci"}
	tag := "activediq-host-proof:" + strconv.FormatInt(time.Now().UnixNano(), 36)
	log("building cmd/server and %s", imageDockerfile)
	if err := BuildImage(ctx, repo, tag); err != nil {
		return o, err
	}
	defer func() { _, _ = docker(context.Background(), nil, "rmi", "-f", tag) }()

	// --- remote DSN cases: each is a real boot of the real server, offered a DSN to a non-loopback host.
	// That host is a listener this harness owns (dialSink): "Contacted" is whether anything connected to it,
	// not how long the boot took (T-1415). The refusal text, which the store emits before any dial, is
	// asserted separately.
	bad := []struct{ mode, extra string }{
		{"disable", "sslmode=disable"},
		{"allow", "sslmode=allow"},
		{"prefer", "sslmode=prefer"},
		{"require", "sslmode=require"},
		{"verify-ca (no sslrootcert)", "sslmode=verify-ca"},
	}
	kek, kekDone, err := provisionKEK(ctx, tag)
	defer kekDone()
	if err != nil {
		return o, fmt.Errorf("provision the KEK: %v", err)
	}
	for _, b := range bad {
		sink, err := newDialSink()
		if err != nil {
			return o, err
		}
		// Positive control: the sink counts a dial on this machine. Without it a green result could only
		// mean the counter is unreachable from here.
		if err := sinkSelfTest(sink); err != nil {
			sink.Close()
			return o, err
		}
		p, err := freePort()
		if err != nil {
			return o, err
		}
		c, err := runServer(ctx, tag, append([]string{
			"ACTIVEDIQ_DATABASE_DSN=postgres://u:p@" + sink.Addr() + "/d?" + b.extra,
			fmt.Sprintf("ACTIVEDIQ_API_ADDR=127.0.0.1:%d", p),
		}, kek.env...), append([]string{"--user", fmt.Sprintf("%d:%d", serviceUID, serviceUID), "--tmpfs", tlsMount + ":uid=10001,gid=10001,mode=0700"}, kek.mounts()...)...)
		if err != nil {
			sink.Close()
			return o, err
		}
		start := time.Now()
		code, _, exited := waitExit(ctx, c, 60*time.Second)
		logs := combinedLogs(ctx, c)
		took := time.Since(start)
		c.rm()
		refused := exited && code != 0 && strings.Contains(logs, "refusing the database connection")
		conns, nbytes := sink.Seen()
		sink.Close()
		o.DSN = append(o.DSN, dsnProbe(b.mode, refused, sink))
		log("dsn %-28s refused=%v exit=%d in %s; sink saw %d connection(s), %d byte(s)", b.mode, refused, code, took.Round(time.Millisecond), conns, nbytes)
	}

	// --- the booted install: PostgreSQL on loopback (exempt from the TLS rule), migrated.
	db, err := pg.NewDatabase(ctx)
	if err != nil {
		return o, err
	}
	defer db.Drop(context.Background())
	ms, ps, err := pgharness.ListMigrations(filepath.Join(repo, "migrations"))
	if err != nil || len(ps) > 0 {
		return o, fmt.Errorf("migrations: %v %v", err, ps)
	}
	if failed, msg, err := pgharness.Apply(ctx, db, ms); err != nil || failed != "" {
		return o, fmt.Errorf("migrate %s: %s %v", failed, msg, err)
	}
	port, err := freePort()
	if err != nil {
		return o, err
	}
	vol := uniqueVolume("host-proof-tls")
	defer func() { _, _ = docker(context.Background(), nil, "volume", "rm", "-f", vol) }()
	c, err := runServer(ctx, tag, append([]string{
		"ACTIVEDIQ_DATABASE_DSN=" + db.AppDSN(),
		fmt.Sprintf("ACTIVEDIQ_API_ADDR=127.0.0.1:%d", port),
		"ACTIVEDIQ_API_TLS_DIR=" + tlsMount,
	}, kek.env...), append([]string{"--user", fmt.Sprintf("%d:%d", serviceUID, serviceUID), "-v", vol + ":" + tlsMount}, kek.mounts()...)...)
	if err != nil {
		return o, err
	}
	defer c.rm()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if err := waitListen(ctx, c, addr, 30*time.Second); err != nil {
		return o, fmt.Errorf("the install did not boot: %v\n%s", err, combinedLogs(ctx, c))
	}
	log("booted %s", addr)

	// Positive control for the DSN case: the same server, loopback DSN, completes boot (above); the
	// compliant remote form is covered by store.CheckTransport's own tests (verify-full needs a TLS PostgreSQL).
	o.DSN = append(o.DSN, DSNProbe{Mode: "loopback (exempt)", Remote: false, Accepted: true, MustAccept: true})

	// Service identity: what the kernel says, not what the image config says.
	pidOut, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Pid}}", c.id)
	pid := strings.TrimSpace(pidOut)
	uid, err := procUID(pid)
	if err != nil {
		return o, err
	}
	cfgUser, _ := docker(ctx, nil, "inspect", "-f", "{{.Config.User}}", c.id)
	o.Service = &Service{Account: strings.TrimSpace(cfgUser), UID: &uid}

	// First-run state: TLS only, nothing answers plaintext, no well-known login works.
	roots, err := serverRoots(ctx, c)
	if err != nil {
		return o, err
	}
	o.First = firstRun(addr, roots)

	// Files: the TLS directory and its contents, from the container's own tar headers.
	fs, err := tlsFiles(ctx, c, uid)
	if err != nil {
		return o, err
	}
	o.Files = fs

	// Dump posture: kernel view of the live process.
	o.Dumps = dumpPosture(ctx, c, pid)

	// Setup secret: the file the server wrote, claimed twice over TLS, then an expired one.
	su, err := setupProbe(ctx, c, addr, roots, uid)
	if err != nil {
		return o, fmt.Errorf("setup secret probe: %v", err)
	}
	exp, err := expiredSetupProbe(ctx, tag, db.AppDSN(), kek, log)
	if err != nil {
		return o, fmt.Errorf("expired setup secret probe: %v", err)
	}
	su.ExpiredAccepted = exp
	o.Setup = su
	log("setup secret: used_once=%v accepted_again=%v expired_accepted=%v readable_by_others=%v", su.UsedOnce, su.AcceptedAgain, su.ExpiredAccepted, su.ReadableByOthers)
	return o, nil
}

const setupSecretPath = tlsMount + "/setup/setup-secret"

// readSetupSecret copies the setup secret file out of the container and returns its tar header and text.
func readSetupSecret(ctx context.Context, c *container) (*tar.Header, string, error) {
	b, err := exec.CommandContext(ctx, "docker", "cp", c.id+":"+setupSecretPath, "-").Output()
	if err != nil {
		return nil, "", fmt.Errorf("docker cp %s: %v", setupSecretPath, err)
	}
	tr := tar.NewReader(bytes.NewReader(b))
	h, err := tr.Next()
	if err != nil {
		return nil, "", err
	}
	data, err := io.ReadAll(tr)
	return h, strings.TrimSpace(string(data)), err
}

// probeOwner is the first-owner detail block every claim carries. The route validates it before it looks at
// the secret (a 400 never confirms the secret), so a claim without a valid owner proves nothing (T-1161).
const probeOwner = `{"displayName":"Host Proof Owner","email":"owner@host-proof.invalid"}`

// claimSetup posts the secret and a valid first owner to the claim route over verified TLS and returns the
// HTTP status.
func claimSetup(addr string, roots *x509.CertPool, secret string) (int, error) {
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	body := strings.NewReader(`{"secret":` + strconv.Quote(secret) + `,"owner":` + probeOwner + `}`)
	req, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/api/v1/setup/claim", body)
	req.Header.Set("Content-Type", "application/json")
	r, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	_ = r.Body.Close()
	return r.StatusCode, nil
}

// setupProbe reads the secret as the file system shows it, then uses it twice. A status that is neither
// the success (204) nor the uniform refusal (401) is a broken probe, not a verdict.
func setupProbe(ctx context.Context, c *container, addr string, roots *x509.CertPool, svcUID int) (*Setup, error) {
	h, secret, err := readSetupSecret(ctx, c)
	if err != nil {
		return nil, err
	}
	mode := h.FileInfo().Mode().Perm()
	su := &Setup{ReadableByOthers: mode&0o077 != 0 || (h.Uid != svcUID && h.Uid != 0)}
	first, err := claimSetup(addr, roots, secret)
	if err != nil {
		return nil, err
	}
	again, err := claimSetup(addr, roots, secret)
	if err != nil {
		return nil, err
	}
	if first != http.StatusNoContent && first != http.StatusUnauthorized || again != http.StatusNoContent && again != http.StatusUnauthorized {
		return nil, fmt.Errorf("unexpected claim statuses %d then %d\nserver log:\n%s", first, again, combinedLogs(ctx, c))
	}
	su.UsedOnce = first == http.StatusNoContent
	su.AcceptedAgain = again == http.StatusNoContent
	return su, nil
}

// expiredSetupProbe boots a second server with a 2 s setup lifetime, waits past it and presents the
// secret. It reports whether the expired secret was accepted.
func expiredSetupProbe(ctx context.Context, tag, dsn string, kek kekKit, log func(string, ...any)) (bool, error) {
	port, err := freePort()
	if err != nil {
		return false, err
	}
	vol := uniqueVolume("host-proof-tls-exp")
	defer func() { _, _ = docker(context.Background(), nil, "volume", "rm", "-f", vol) }()
	c, err := runServer(ctx, tag, append([]string{
		"ACTIVEDIQ_DATABASE_DSN=" + dsn,
		fmt.Sprintf("ACTIVEDIQ_API_ADDR=127.0.0.1:%d", port),
		"ACTIVEDIQ_API_TLS_DIR=" + tlsMount,
		"ACTIVEDIQ_SETUP_TTL=2s",
	}, kek.env...), append([]string{"--user", fmt.Sprintf("%d:%d", serviceUID, serviceUID), "-v", vol + ":" + tlsMount}, kek.mounts()...)...)
	if err != nil {
		return false, err
	}
	defer c.rm()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if err := waitListen(ctx, c, addr, 30*time.Second); err != nil {
		return false, fmt.Errorf("the short-lived install did not boot: %v\n%s", err, combinedLogs(ctx, c))
	}
	roots, err := serverRoots(ctx, c)
	if err != nil {
		return false, err
	}
	_, secret, err := readSetupSecret(ctx, c)
	if err != nil {
		return false, err
	}
	time.Sleep(3 * time.Second)
	st, err := claimSetup(addr, roots, secret)
	if err != nil {
		return false, err
	}
	log("expired setup secret presented: status %d", st)
	switch st {
	case http.StatusNoContent:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	}
	return false, fmt.Errorf("unexpected status %d for an expired secret", st)
}

func waitListen(ctx context.Context, c *container, addr string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		out, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Running}}", c.id)
		if strings.TrimSpace(out) != "true" {
			return fmt.Errorf("container exited")
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("no TLS listener on %s after %s", addr, d)
}

func procUID(pid string) (int, error) {
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "Uid:" {
			return strconv.Atoi(f[2]) // effective uid
		}
	}
	return 0, fmt.Errorf("no Uid line in /proc/%s/status", pid)
}

// serverRoots reads the certificate the server generated from its TLS directory and returns it as the
// only trust root: the probes then verify the listener properly, as an operator who pinned the shown
// fingerprint would.
func serverRoots(ctx context.Context, c *container) (*x509.CertPool, error) {
	b, err := exec.CommandContext(ctx, "docker", "cp", c.id+":"+tlsMount+"/.", "-").Output()
	if err != nil {
		return nil, fmt.Errorf("docker cp: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(b))
	pool := x509.NewCertPool()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, _ := io.ReadAll(tr)
		if blk, _ := pem.Decode(data); blk != nil && blk.Type == "CERTIFICATE" {
			pool.AppendCertsFromPEM(data)
		}
	}
	return pool, nil
}

func firstRun(addr string, roots *x509.CertPool) *FirstRun {
	fr := &FirstRun{}
	l := Listener{Addr: addr}
	// Plaintext probe: an HTTP request in the clear must not get an HTTP answer.
	if conn, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		l.PlaintextResponds = PlaintextServes(string(buf[:n]))
		_ = conn.Close()
	}
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	if conn, err := tls.Dial("tcp", addr, cfg); err == nil { // verified against the server's own certificate
		l.TLS = true
		_ = conn.Close()
	}
	fr.Listeners = []Listener{l}
	for _, cred := range [][2]string{{"admin", "admin"}, {"admin", "password"}, {"administrator", "administrator"}, {"root", "root"}, {"activediq", "activediq"}} {
		for _, path := range []string{"/", "/api/v1/", "/api/v1/session"} {
			req, _ := http.NewRequest(http.MethodGet, "https://"+addr+path, nil)
			req.SetBasicAuth(cred[0], cred[1])
			r, err := cl.Do(req)
			if err != nil {
				continue
			}
			_ = r.Body.Close()
			if r.StatusCode/100 == 2 && path != "/" { // "/" may serve the public shell; only an API 2xx is a login
				fr.DefaultCredentials = append(fr.DefaultCredentials, cred[0]+" on "+path)
			}
		}
	}
	return fr
}

func tlsFiles(ctx context.Context, c *container, svcUID int) ([]File, error) {
	cmd := exec.CommandContext(ctx, "docker", "cp", c.id+":"+tlsMount+"/.", "-")
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker cp: %v", err)
	}
	var fs []File
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := filepath.Clean(h.Name)
		kind := "tls-key"
		if h.Typeflag == tar.TypeDir {
			kind = "tls-dir"
			if name == "." {
				name = tlsMount
			}
		}
		mode := h.FileInfo().Mode().Perm()
		f := File{Path: name, Kind: kind, Mode: fmt.Sprintf("%04o", mode), Owner: strconv.Itoa(h.Uid)}
		f.ReadableByOthers = mode&0o044 != 0 || (h.Uid != svcUID && h.Uid != 0)
		f.WritableByOthers = mode&0o022 != 0
		if kind == "tls-key" && !strings.HasSuffix(name, ".crt") && !strings.HasSuffix(name, ".pem") || kind == "tls-dir" {
			fs = append(fs, f)
		} else if mode&0o022 != 0 { // a certificate may be world-readable, never writable
			fs = append(fs, f)
		}
	}
	if len(fs) == 0 {
		return nil, fmt.Errorf("the TLS directory is empty: the server wrote no key")
	}
	return fs, nil
}

func dumpPosture(ctx context.Context, c *container, pid string) *Dumps {
	d := &Dumps{}
	if b, err := os.ReadFile("/proc/" + pid + "/limits"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Max core file size") {
				f := strings.Fields(l)
				d.CoreLimitZero = len(f) >= 6 && f[4] == "0" && f[5] == "0"
			}
		}
	}
	// A non-dumpable process's /proc/<pid> entries are owned by root, not by the process's uid.
	if out, err := exec.CommandContext(ctx, "stat", "-c", "%u", "/proc/"+pid).Output(); err == nil {
		d.NotDumpable = strings.TrimSpace(string(out)) == "0"
	}
	env, _ := docker(ctx, nil, "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", c.id)
	for _, e := range strings.Split(env, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(e), "="); ok && k == "GOTRACEBACK" && (v == "crash" || v == "wer") {
			d.TracebackCrash = true
		}
	}
	// pprof: the default mux route must not answer.
	return d
}
