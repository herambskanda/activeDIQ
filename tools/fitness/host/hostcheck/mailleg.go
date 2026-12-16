package hostcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/tools/fitness/pgharness"
)

const (
	mailOwner = "owner@lab.test"
	// mailSubject is the AN-8 owner alert a break-glass password sign-in raises: the mail that needs no directory.
	mailSubject = "break-glass password accepted"
	mailCAMount = "/var/lib/activediq/mail-ca.pem"
	// mailWait covers the alert drain (1 min), the dispatcher (30 s) and one retry back-off (1 min).
	mailWait = 4 * time.Minute
)

var sinkImageRE = regexp.MustCompile(`image: (axllent/mailpit:\S+@sha256:[0-9a-f]+)`)

// sinkImage is the lab's digest-pinned mail sink, read from the lab compose file so there is one pin.
func sinkImage(compose []byte) (string, error) {
	m := sinkImageRE.FindSubmatch(compose)
	if m == nil {
		return "", fmt.Errorf("lab/docker-compose.yml names no digest-pinned mailpit image")
	}
	return string(m[1]), nil
}

// heldMessages is how many messages the mail sink at base holds that match query.
func heldMessages(base, query string) (int, error) {
	cl := &http.Client{Timeout: 5 * time.Second}
	r, err := cl.Get(base + "/api/v1/search?query=" + url.QueryEscape(query))
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the mail sink answered %d", r.StatusCode)
	}
	var v struct {
		Messages []json.RawMessage `json:"messages"`
	}
	// Decode on its own line: in a return list, len would run before it and always count 0.
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&v); err != nil {
		return 0, err
	}
	return len(v.Messages), nil
}

// mailDelivery is M2a-F5 acceptance 25 on the booted image: the owner sets a STARTTLS relay whose certificate
// chains to a per-run CA, and the owner alert must fail verification without ACTIVEDIQ_EGRESS_CA_FILE and arrive
// with it. The account is the first one, made with mailOwner; the caller has removed its own server.
func mailDelivery(ctx context.Context, repo, tag, addr string, db *pgharness.Database, env, common []string, user, pw, seed string) error {
	compose, err := os.ReadFile(filepath.Join(repo, "lab/docker-compose.yml"))
	if err != nil {
		return err
	}
	image, err := sinkImage(compose)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "host-mail-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if out, err := exec.CommandContext(ctx, "sh", filepath.Join(repo, "lab/bin/mail-sink-tls.sh"), dir).CombinedOutput(); err != nil {
		return fmt.Errorf("mail sink certificates: %v: %s", err, out)
	}
	smtp, err := freePort()
	if err != nil {
		return err
	}
	api, err := freePort()
	if err != nil {
		return err
	}
	out, err := docker(ctx, nil, "run", "-d",
		"-p", fmt.Sprintf("127.0.0.1:%d:1025", smtp), "-p", fmt.Sprintf("127.0.0.1:%d:8025", api),
		"-v", dir+":/tls:ro", "-e", "MP_SMTP_TLS_CERT=/tls/tls.crt", "-e", "MP_SMTP_TLS_KEY=/tls/tls.key",
		"-e", "MP_SMTP_REQUIRE_STARTTLS=true", image)
	if err != nil {
		return err
	}
	sink := &container{id: strings.TrimSpace(out)}
	defer sink.rm()
	held := func() (int, error) {
		return heldMessages(fmt.Sprintf("http://127.0.0.1:%d", api), `to:`+mailOwner+` subject:"`+mailSubject+`"`)
	}
	if err := until(ctx, 30*time.Second, "the mail sink to answer", func() (bool, error) {
		_, err := held()
		return err == nil, nil
	}); err != nil {
		return err
	}

	base := "https://" + addr
	env = append(env[:len(env):len(env)], "ACTIVEDIQ_EGRESS_ALLOW=127.0.0.1/32")
	// boot starts the server and returns it with a client that trusts only its certificate.
	boot := func(env, common []string) (*container, *http.Client, error) {
		c, err := runServer(ctx, tag, env, common...)
		if err != nil {
			return nil, nil, err
		}
		var roots *x509.CertPool
		if err = waitListen(ctx, c, addr, 2*time.Minute); err == nil {
			if roots, err = serverRoots(ctx, c); err == nil {
				err = waitReady(roots, addr, 30*time.Second)
			}
		}
		if err != nil {
			err = fmt.Errorf("%v\nserver log:\n%s", err, combinedLogs(ctx, c))
			c.rm()
			return nil, nil, err
		}
		return c, &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}, nil
	}

	// Without the CA file: the relay's certificate must not verify.
	c, cl, err := boot(env, common)
	if err != nil {
		return err
	}
	defer c.rm()
	// The export leg spent the TOTP step after the then-current one; wait until a later one can be presented.
	select {
	case <-time.After(31 * time.Second):
	case <-ctx.Done():
		return ctx.Err()
	}
	session, err := signIn(cl, base, user, pw, seed)
	if err != nil {
		return err
	}
	if err := setRelay(ctx, cl, base, session, smtp); err != nil {
		return err
	}
	// The accepted password raises the alert; no second factor is needed for it.
	raise := func() error {
		r, err := postJSON(cl, base+"/api/v1/auth/break-glass/password", "", map[string]string{"username": user, "password": pw})
		if err != nil {
			return err
		}
		if r.StatusCode != http.StatusNoContent {
			return fmt.Errorf("the password step answered %d, want 204", r.StatusCode)
		}
		return nil
	}
	if err := raise(); err != nil {
		return err
	}
	admin, err := db.Admin(ctx)
	if err != nil {
		return err
	}
	defer admin.Close(context.Background())
	if err := until(ctx, mailWait, "a delivery to fail TLS verification", func() (bool, error) {
		var n int
		err := admin.QueryRow(ctx, `SELECT count(*) FROM public.notify_deliveries WHERE last_error_code = $1`, "tls_failed").Scan(&n)
		return n > 0, err
	}); err != nil {
		return fmt.Errorf("%w\nserver log:\n%s", err, combinedLogs(ctx, c))
	}
	if n, err := held(); err != nil || n != 0 {
		return fmt.Errorf("without ACTIVEDIQ_EGRESS_CA_FILE the sink holds %d alert(s), want 0: %v", n, err)
	}
	c.rm()

	// With the CA file the same relay verifies and the alert arrives.
	c2, cl2, err := boot(append(env, "ACTIVEDIQ_EGRESS_CA_FILE="+mailCAMount),
		append(common[:len(common):len(common)], "-v", filepath.Join(dir, "ca.pem")+":"+mailCAMount+":ro"))
	if err != nil {
		return err
	}
	defer c2.rm()
	cl = cl2
	if err := raise(); err != nil {
		return err
	}
	if err := until(ctx, mailWait, "the owner alert to arrive", func() (bool, error) {
		n, err := held()
		return n > 0, err
	}); err != nil {
		return fmt.Errorf("%w\nserver log:\n%s", err, combinedLogs(ctx, c2))
	}
	return nil
}

// setRelay saves the sink as the tenant's STARTTLS relay. The session has just passed MFA, which is the
// fresh check this write needs.
func setRelay(ctx context.Context, cl *http.Client, base, session string, port int) error {
	header, value, err := csrfToken(cl, base, session)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"allowedDomains": []string{"lab.test"},
		"relay":          map[string]any{"host": "127.0.0.1", "port": port, "security": "starttls", "from": "activediq@lab.test"},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/api/v1/notify/settings", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", session)
	req.Header.Set(header, value)
	r, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		return fmt.Errorf("PUT notify settings answered %d, want 200: %s", r.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// until polls ok once a second until it is true, it fails, or d passes.
func until(ctx context.Context, d time.Duration, what string, ok func() (bool, error)) error {
	for deadline := time.Now().Add(d); ; {
		done, err := ok()
		if err != nil || done {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %s waiting for %s", d, what)
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
