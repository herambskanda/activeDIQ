package snowtest

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// FaultKind is a failure the stand-in can be told to answer with.
type FaultKind string

// The faults of spec e2-10 section 6b.
const (
	FaultExpiredToken FaultKind = "expired_token"
	FaultForbidden    FaultKind = "forbidden"
	FaultNotFound     FaultKind = "not_found"
	FaultRateLimited  FaultKind = "rate_limited"
	FaultServerError  FaultKind = "server_error"
	FaultUnavailable  FaultKind = "unavailable"
	FaultAccepted     FaultKind = "accepted"
	FaultSlow         FaultKind = "slow"
	FaultACLSilence   FaultKind = "acl_silence"
)

var faultKinds = []FaultKind{FaultExpiredToken, FaultForbidden, FaultNotFound, FaultRateLimited, FaultServerError,
	FaultUnavailable, FaultAccepted, FaultSlow, FaultACLSilence}

// TokenTable names the token endpoint in Fault.Table.
const TokenTable = "oauth_token"

// Fault makes requests fail. Table is a table name or TokenTable ("" is every request); Count is how many
// requests it applies to (0 is until ClearFaults).
type Fault struct {
	Table             string    `json:"table"`
	Kind              FaultKind `json:"kind"`
	Count             int       `json:"count"`
	RetryAfterSeconds int       `json:"retry_after_seconds"`
	DelayMillis       int       `json:"delay_millis"`
}

// InjectFault queues a fault. Faults apply in the order they were injected.
func (f *Fake) InjectFault(x Fault) error {
	if !slices.Contains(faultKinds, x.Kind) || x.Count < 0 || x.DelayMillis < 0 || x.RetryAfterSeconds < 0 {
		return fmt.Errorf("snowtest: invalid fault %q", x.Kind)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = append(f.faults, &x)
	return nil
}

// ClearFaults removes every queued fault.
func (f *Fake) ClearFaults() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = nil
}

func (f *Fake) takeFault(table string) (Fault, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, x := range f.faults {
		if x.Table != "" && x.Table != table {
			continue
		}
		out := *x
		if x.Count > 0 {
			if x.Count--; x.Count == 0 {
				f.faults = slices.Delete(f.faults, i, i+1)
			}
		}
		return out, true
	}
	return Fault{}, false
}

// applyFault answers with the next fault for table. It reports whether the request is finished, and whether a
// read must come back empty (ACL silence).
func (f *Fake) applyFault(w http.ResponseWriter, r *http.Request, table string) (done, silent bool) {
	x, ok := f.takeFault(table)
	if !ok {
		return false, false
	}
	switch x.Kind {
	case FaultExpiredToken:
		unauthenticated(w)
	case FaultForbidden:
		tableError(w, http.StatusForbidden, "Operation Failed", "ACL Exception due to ACL restriction")
	case FaultNotFound:
		notFound(w)
	case FaultRateLimited:
		h := w.Header()
		h.Set("Retry-After", strconv.Itoa(x.RetryAfterSeconds))
		h.Set("X-RateLimit-Limit", "1000")
		h.Set("X-RateLimit-Reset", strconv.FormatInt(f.Now().Add(time.Duration(x.RetryAfterSeconds)*time.Second).Unix(), 10))
		h.Set("X-RateLimit-Rule", "standin-rule")
		tableError(w, http.StatusTooManyRequests, "Rate limit exceeded", "Rate limit rule standin-rule")
	case FaultServerError:
		tableError(w, http.StatusInternalServerError, "Internal error", "injected")
	case FaultUnavailable:
		tableError(w, http.StatusServiceUnavailable, "Service unavailable", "injected")
	case FaultAccepted:
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted"})
	case FaultSlow:
		t := time.NewTimer(time.Duration(x.DelayMillis) * time.Millisecond)
		defer t.Stop()
		select {
		case <-t.C:
			return false, false
		case <-r.Context().Done():
		}
	case FaultACLSilence:
		if r.Method == http.MethodGet {
			return false, true
		}
		tableError(w, http.StatusForbidden, "Operation Failed", "ACL Exception due to ACL restriction")
	}
	return true, false
}
