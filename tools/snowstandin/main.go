// Command snowstandin serves the local stand-in for ServiceNow (spec e2-10 section 6b) for the lab, CI and
// demos. It is not ServiceNow, says so on every response, and is never part of a release (fitness case
// itsm_standin_not_shipped).
//
//	SNOWSTANDIN_CLIENT_ID=... SNOWSTANDIN_CLIENT_SECRET=... go run ./tools/snowstandin [-listen 127.0.0.1:8099]
//
// The contract surface is snowtest.Fake's handler. The control API under /standin/ (create and edit tickets, set
// the clock, inject faults, revoke the client, read journals, reset) answers loopback callers and, with
// -control-allow, a private lab network.
package main

import (
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/itsm/servicenow/snowtest"
)

const maxBody = 1 << 20

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>` + snowtest.Label + `</title></head>
<body><h1>` + snowtest.Label + `</h1><p>It answers only what the activeDIQ adapter calls. Nothing here is proved against a real instance.</p></body></html>
`

// privateRanges are the networks a lab can be on.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// parseAllow reads the -control-allow list. Only ranges inside private address space are accepted.
func parseAllow(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, err
		}
		inside := false
		for _, r := range privateRanges {
			inside = inside || (p.Bits() >= r.Bits() && r.Contains(p.Addr()))
		}
		if !inside {
			return nil, fmt.Errorf("%s is not a private range", p)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func mayControl(remote string, allow []netip.Prefix) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	addr := ap.Addr().Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, p := range allow {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v, json.FormatNilSliceAsNull(false))
}

// answer replies ok, or 400 with the error: control callers are the lab's own scripts.
func answer(w http.ResponseWriter, ok any, err error) {
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, ok)
}

func read(r *http.Request, into any) error {
	return json.UnmarshalRead(r.Body, into, json.RejectUnknownMembers(true))
}

var done = map[string]string{"status": "ok"}

func controlMux(f *snowtest.Fake) *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("POST /standin/users", func(w http.ResponseWriter, r *http.Request) {
		var u snowtest.User
		err := read(r, &u)
		if err == nil {
			err = f.PutUser(u)
		}
		answer(w, done, err)
	})
	m.HandleFunc("POST /standin/catalog_items", func(w http.ResponseWriter, r *http.Request) {
		var c snowtest.CatalogItem
		err := read(r, &c)
		if err == nil {
			err = f.PutCatalogItem(c)
		}
		answer(w, done, err)
	})
	m.HandleFunc("POST /standin/tickets", func(w http.ResponseWriter, r *http.Request) {
		var t snowtest.Ticket
		var id string
		err := read(r, &t)
		if err == nil {
			id, err = f.CreateTicket(t)
		}
		answer(w, map[string]string{"sys_id": id}, err)
	})
	// An edit overlays the members it names on the ticket.
	m.HandleFunc("POST /standin/tickets/{id}", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			var bad error
			err = f.UpdateTicket(r.PathValue("id"), func(t *snowtest.Ticket) {
				bad = json.Unmarshal(body, t, json.RejectUnknownMembers(true))
				if bad != nil {
					t.State = "" // refused by validation: a half-read edit is never stored
				}
			})
			if bad != nil {
				err = bad
			}
		}
		answer(w, done, err)
	})
	m.HandleFunc("GET /standin/tickets/{id}", func(w http.ResponseWriter, r *http.Request) {
		t, ok := f.Ticket(r.PathValue("id"))
		if !ok {
			reply(w, http.StatusNotFound, map[string]string{"error": "no such ticket"})
			return
		}
		reply(w, http.StatusOK, t)
	})
	m.HandleFunc("GET /standin/journal/{id}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusOK, f.Journal(r.PathValue("id")))
	})
	m.HandleFunc("POST /standin/clock", func(w http.ResponseWriter, r *http.Request) {
		var c struct {
			Set            time.Time `json:"set"`
			AdvanceSeconds int       `json:"advance_seconds"`
		}
		err := read(r, &c)
		if err == nil && c.AdvanceSeconds < 0 {
			err = errors.New("advance_seconds must not be negative")
		}
		if err == nil {
			if !c.Set.IsZero() {
				f.SetClock(c.Set)
			}
			if c.AdvanceSeconds > 0 {
				f.Advance(time.Duration(c.AdvanceSeconds) * time.Second)
			}
		}
		answer(w, done, err)
	})
	m.HandleFunc("POST /standin/faults", func(w http.ResponseWriter, r *http.Request) {
		var x snowtest.Fault
		err := read(r, &x)
		if err == nil {
			err = f.InjectFault(x)
		}
		answer(w, done, err)
	})
	m.HandleFunc("DELETE /standin/faults", func(w http.ResponseWriter, _ *http.Request) {
		f.ClearFaults()
		answer(w, done, nil)
	})
	m.HandleFunc("POST /standin/client/revoke", func(w http.ResponseWriter, _ *http.Request) {
		f.RevokeClient()
		answer(w, done, nil)
	})
	m.HandleFunc("POST /standin/client/token_ttl", func(w http.ResponseWriter, r *http.Request) {
		var c struct {
			Seconds int `json:"seconds"`
		}
		err := read(r, &c)
		if err == nil && c.Seconds < 1 {
			err = errors.New("seconds must be positive")
		}
		if err == nil {
			f.SetTokenTTL(time.Duration(c.Seconds) * time.Second)
		}
		answer(w, done, err)
	})
	m.HandleFunc("POST /standin/reset", func(w http.ResponseWriter, _ *http.Request) {
		f.Reset()
		answer(w, done, nil)
	})
	return m
}

// newHandler serves the page, the control API and the contract surface.
func newHandler(f *snowtest.Fake, allow []netip.Prefix) http.Handler {
	control, contract := controlMux(f), f.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", snowtest.Label)
		switch {
		case r.URL.Path == "/" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, page)
		case strings.HasPrefix(r.URL.Path, "/standin/"):
			if !mayControl(r.RemoteAddr, allow) {
				reply(w, http.StatusForbidden, map[string]string{"error": "the control API answers loopback or the lab network only"})
				return
			}
			// Requiring JSON on every write forces a preflight on a cross-origin browser request.
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); r.Method != http.MethodGet && (err != nil || mt != "application/json") {
				reply(w, http.StatusUnsupportedMediaType, map[string]string{"error": "send application/json"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			control.ServeHTTP(w, r)
		default:
			contract.ServeHTTP(w, r)
		}
	})
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8099", "address to serve on")
	allowFlag := flag.String("control-allow", "", "comma-separated private CIDRs that may use the control API besides loopback")
	cert := flag.String("tls-cert", "", "TLS certificate file (with -tls-key)")
	key := flag.String("tls-key", "", "TLS key file")
	flag.Parse()
	id, secret := os.Getenv("SNOWSTANDIN_CLIENT_ID"), os.Getenv("SNOWSTANDIN_CLIENT_SECRET")
	if id == "" || secret == "" {
		return errors.New("set SNOWSTANDIN_CLIENT_ID and SNOWSTANDIN_CLIENT_SECRET")
	}
	allow, err := parseAllow(*allowFlag)
	if err != nil {
		return fmt.Errorf("-control-allow: %w", err)
	}
	srv := &http.Server{Addr: *listen, Handler: newHandler(snowtest.New(id, secret), allow), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("%s, listening on %s", snowtest.Label, *listen)
	if *cert != "" || *key != "" {
		return srv.ListenAndServeTLS(*cert, *key)
	}
	return srv.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
