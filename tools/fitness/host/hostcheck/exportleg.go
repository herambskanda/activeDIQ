package hostcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// exportReport is a library report every install ships. On an install with no directory it succeeds with no
// rows (createReportRun), and its export is still a real file with a header, so no directory is needed here.
const exportReport = "usr-03"

// exportDownload is M2a-F5 acceptance 28 on the booted image with its fresh blob volume: create the first local
// administrator, sign in, run a report, export it as CSV and download the file. It returns the file's size.
func exportDownload(ctx context.Context, tag, base string, roots *x509.CertPool, env, common []string) (int, error) {
	user, pw := "export-admin", "pw-"+randomHex(12)
	seed, err := initLocal(ctx, tag, "host", env, common, user, pw)
	if err != nil {
		return 0, err
	}
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	session, err := signIn(cl, base, user, pw, seed)
	if err != nil {
		return 0, err
	}
	header, value, err := csrfToken(cl, base, session)
	if err != nil {
		return 0, err
	}
	call := func(method, path, body string, want int) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, base+"/api/v1"+path, strings.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Cookie", session)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(header, value)
		}
		r, err := cl.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer r.Body.Close()
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return nil, nil, err
		}
		if r.StatusCode != want {
			return nil, nil, fmt.Errorf("%s %s answered %d, want %d: %s", method, path, r.StatusCode, want, strings.TrimSpace(string(b)))
		}
		return r, b, nil
	}
	// job creates a run or an export and polls it until it has succeeded.
	job := func(create, body, poll string) (string, error) {
		var j struct {
			ID    string `json:"id"`
			State string `json:"state"`
		}
		_, b, err := call(http.MethodPost, create, body, http.StatusAccepted)
		if err != nil {
			return "", err
		}
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
			if err := json.Unmarshal(b, &j); err != nil || j.ID == "" {
				return "", fmt.Errorf("%s answered no job: %s", create, strings.TrimSpace(string(b)))
			}
			switch {
			case j.State == "succeeded":
				return j.ID, nil
			case j.State != "queued" && j.State != "running":
				return "", fmt.Errorf("the job of %s ended %q: %s", create, j.State, strings.TrimSpace(string(b)))
			case time.Now().After(deadline):
				return "", fmt.Errorf("the job of %s is still %q after 2 minutes", create, j.State)
			}
			if _, b, err = call(http.MethodGet, poll+j.ID, "", http.StatusOK); err != nil {
				return "", err
			}
		}
	}
	run, err := job("/reports/runs", `{"definitionId":"`+exportReport+`"}`, "/reports/runs/")
	if err != nil {
		return 0, err
	}
	export, err := job("/reports/runs/"+run+"/exports", `{"format":"csv"}`, "/reports/exports/")
	if err != nil {
		return 0, err
	}
	r, file, err := call(http.MethodGet, "/reports/exports/"+export+"/file", "", http.StatusOK)
	if err != nil {
		return 0, err
	}
	if err := checkDownload(r.Header, file); err != nil {
		return 0, err
	}
	return len(file), nil
}

// checkDownload accepts a CSV attachment with a body.
func checkDownload(h http.Header, body []byte) error {
	if ct := h.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		return fmt.Errorf("the download is %q, want text/csv", ct)
	}
	if cd := h.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		return fmt.Errorf("the download is not an attachment: Content-Disposition %q", cd)
	}
	if len(body) == 0 {
		return fmt.Errorf("the downloaded file is empty")
	}
	return nil
}
