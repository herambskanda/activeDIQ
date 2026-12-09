package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/itsm/servicenow/snowtest"
)

const (
	ritm = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cat  = "11111111111111111111111111111111"
)

func do(t *testing.T, h http.Handler, remote, method, path, contentType, body string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	res := w.Result()
	b, _ := io.ReadAll(res.Body)
	if res.Header.Get("Server") != snowtest.Label {
		t.Errorf("%s %s: Server header %q", method, path, res.Header.Get("Server"))
	}
	return res, string(b)
}

func TestPageSaysItIsNotServiceNow(t *testing.T) {
	h := newHandler(snowtest.New("c", "s"), nil)
	res, body := do(t, h, "192.0.2.7:5000", "GET", "/", "", "")
	if res.StatusCode != 200 || !strings.Contains(body, "<title>Local stand-in for ServiceNow, not ServiceNow</title>") ||
		!strings.Contains(body, "<h1>Local stand-in for ServiceNow, not ServiceNow</h1>") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}

func TestControlAPIDrivesTheStandin(t *testing.T) {
	f := snowtest.New("c", "s")
	h := newHandler(f, nil)
	post := func(path, body string, want int) string {
		t.Helper()
		res, out := do(t, h, "127.0.0.1:5000", "POST", path, "application/json", body)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d %s", path, body, res.StatusCode, out)
		}
		return out
	}
	post("/standin/clock", `{"set":"2026-01-02T03:04:05Z"}`, 200)
	post("/standin/catalog_items", `{"sys_id":"`+cat+`","name":"Share","active":true}`, 200)
	post("/standin/users", `{"sys_id":"`+cat+`","user_name":"jdoe"}`, 200)
	if out := post("/standin/tickets", `{"sys_id":"`+ritm+`","cat_item":"`+cat+`","active":true}`, 200); !strings.Contains(out, ritm) {
		t.Fatal(out)
	}
	post("/standin/clock", `{"advance_seconds":60}`, 200)
	post("/standin/tickets/"+ritm, `{"state":"3","active":false}`, 200)
	tk, _ := f.Ticket(ritm)
	if tk.State != "3" || tk.Active || tk.CatItem != cat || tk.UpdatedOn.Format(snowtest.TimeLayout) != "2026-01-02 03:05:05" {
		t.Fatalf("%+v", tk)
	}
	post("/standin/tickets/"+ritm, `{"state":"99"}`, 400)
	post("/standin/tickets", `{"nonsense":1}`, 400)
	post("/standin/faults", `{"table":"sys_user","kind":"server_error","count":1}`, 200)
	post("/standin/faults", `{"kind":"nonsense"}`, 400)
	if res, _ := do(t, h, "127.0.0.1:5000", "DELETE", "/standin/faults", "application/json", ""); res.StatusCode != 200 {
		t.Fatalf("clear faults: %d", res.StatusCode)
	}
	post("/standin/client/token_ttl", `{"seconds":1}`, 200)
	post("/standin/client/revoke", `{}`, 200)
	if res, out := do(t, h, "127.0.0.1:5000", "GET", "/standin/journal/"+ritm, "", ""); res.StatusCode != 200 || !strings.Contains(out, "[]") {
		t.Fatalf("journal %d %s", res.StatusCode, out)
	}
	if res, out := do(t, h, "127.0.0.1:5000", "GET", "/standin/tickets/"+ritm, "", ""); res.StatusCode != 200 || !strings.Contains(out, `"state":"3"`) {
		t.Fatalf("ticket %d %s", res.StatusCode, out)
	}
	post("/standin/reset", `{}`, 200)
	if _, ok := f.Ticket(ritm); ok {
		t.Fatal("reset kept the ticket")
	}
}

func TestControlAPIIsLoopbackOrLabOnly(t *testing.T) {
	f := snowtest.New("c", "s")
	lab, err := parseAllow("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	h := newHandler(f, lab)
	for remote, want := range map[string]int{
		"127.0.0.1:1": 200, "[::1]:1": 200, "10.20.3.4:1": 200, "[::ffff:10.20.3.4]:1": 200,
		"10.21.0.1:1": 403, "192.0.2.7:1": 403, "garbage": 403,
	} {
		if res, _ := do(t, h, remote, "POST", "/standin/reset", "application/json", "{}"); res.StatusCode != want {
			t.Errorf("%s: %d, want %d", remote, res.StatusCode, want)
		}
	}
	// A forwarding header is not the caller's address.
	req := httptest.NewRequest("POST", "/standin/reset", strings.NewReader("{}"))
	req.RemoteAddr = "192.0.2.7:1"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("forwarded: %d", w.Code)
	}
	// A browser form post from another origin cannot set this content type without a preflight.
	if res, _ := do(t, h, "127.0.0.1:1", "POST", "/standin/reset", "text/plain", "{}"); res.StatusCode != 415 {
		t.Errorf("text/plain: %d", res.StatusCode)
	}
}

func TestAllowListRefusesPublicRanges(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7", "::/0", "x"} {
		if _, err := parseAllow(s); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
	if p, err := parseAllow(""); err != nil || len(p) != 0 {
		t.Errorf("empty: %v %v", p, err)
	}
	if p, err := parseAllow("192.168.1.0/24, fd00::/8"); err != nil || len(p) != 2 || p[0] != netip.MustParsePrefix("192.168.1.0/24") {
		t.Errorf("lab ranges: %v %v", p, err)
	}
}

func TestTheContractSurfaceIsServed(t *testing.T) {
	h := newHandler(snowtest.New("c", "s"), nil)
	if res, body := do(t, h, "192.0.2.7:1", "GET", "/api/now/table/incident", "", ""); res.StatusCode != 400 || !strings.Contains(body, "unsupported_by_standin") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}
