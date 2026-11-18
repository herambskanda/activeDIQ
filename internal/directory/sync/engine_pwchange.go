package sync

import (
	"context"
	"errors"
	"io"
	gosync "sync"
	"time"

	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Outcome keys of DomainReport.PasswordChange: a fixed vocabulary, never directory text. The state
// names are sd.PasswordChange.String(); the not-confirmed causes are below, suffixed with the
// connector's error code name when it gave one.
const (
	pwOutcomeMismatch  = "not_confirmed.guid_mismatch"
	pwOutcomeNoVerdict = "not_confirmed.no_verdict"
	pwOutcomeProtocol  = "not_confirmed.protocol"
	pwOutcomeCallPre   = "not_confirmed.call."
	pwOutcomeCodePre   = "not_confirmed.code."
)

// pwChangeConcurrency bounds the password-change reads in flight at once: one Read per user would be
// 200k sequential round trips on a big domain, but an unbounded fan-out would hammer the pinned DC.
const pwChangeConcurrency = 8

// needsPasswordChange is whether the observation is a live user whose Cannot Change Password state is read.
func needsPasswordChange(o *inventory.Observation) bool {
	return (o.Kind == inventory.KindUser || o.Kind == inventory.KindInetOrgPerson) && o.State == inventory.ObjLive
}

// readPasswordChanges sets PasswordChange and PasswordChangeAt on every user of the batch from the
// connector's DACL read (Read with include_password_change; the connector classifies, no descriptor byte
// reaches this package), with at most pwChangeConcurrency reads in flight, every one pinned to pin. It fails
// closed (T-1551, security review of T-1472), per object and independent of the others:
//
//   - every outcome stamps PasswordChangeAt, so the stored state is "Not confirmed as of <time>" and
//     never the previous value and never a state read for another object;
//   - a failed, malformed, withheld or missing verdict is PasswordChangeNotConfirmed, counted by a fixed
//     code in the report; the pass goes on with the next object;
//   - a verdict naming another objectGUID is refused;
//   - only a cancelled context is returned, because the whole read is then over (the batch is not used).
//
// Workers write only their own slot of obs; the report is updated after they have all finished.
func (r *readJob) readPasswordChanges(ctx context.Context, obs []inventory.Observation, pin *connectorv1.Guid) error {
	var idx []int
	for i := range obs {
		if needsPasswordChange(&obs[i]) {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil
	}
	type result struct {
		state   sd.PasswordChange
		outcome string
		at      time.Time
	}
	res := make([]result, len(idx))
	next := make(chan int)
	var wg gosync.WaitGroup
	for w := min(pwChangeConcurrency, len(idx)); w > 0; w-- {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range next {
				at := r.e.utc()
				st, oc := r.askPasswordChange(ctx, &obs[idx[k]], pin)
				res[k] = result{st, oc, at}
			}
		}()
	}
feed:
	for k := range idx {
		select {
		case next <- k:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.rep.PasswordChange == nil {
		r.rep.PasswordChange = map[string]int{}
	}
	for k, i := range idx {
		obs[i].PasswordChange, obs[i].PasswordChangeAt = res[k].state, res[k].at
		r.rep.PasswordChange[res[k].outcome]++
	}
	return nil
}

func (r *readJob) askPasswordChange(ctx context.Context, o *inventory.Observation, pin *connectorv1.Guid) (sd.PasswordChange, string) {
	notConfirmed := func(outcome string) (sd.PasswordChange, string) { return sd.PasswordChangeNotConfirmed, outcome }
	obj, err := wireOf(string(o.Object))
	if err != nil {
		return notConfirmed(pwOutcomeProtocol)
	}
	nc, err := wireOf(string(r.nc))
	if err != nil {
		return notConfirmed(pwOutcomeProtocol)
	}
	req := &connectorv1.ReadRequest{
		Connection: r.ref, Guid: obj, NcGuid: nc,
		Attributes:            []string{"objectClass"}, // the contract wants one; the verdict is what is read
		IncludePasswordChange: true,
	}
	if pin != nil {
		req.Dc = &connectorv1.DcSelection{PinnedDsaGuid: pin}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := r.cc.Read(ctx, req)
	if err != nil {
		return notConfirmed(pwOutcomeCallPre + status.Code(err).String())
	}
	var verdict *connectorv1.PasswordChangeVerdict
	seen := false
	for {
		m, err := st.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return notConfirmed(pwOutcomeCallPre + status.Code(err).String())
		}
		if h := m.GetHeader(); h != nil {
			if seen {
				return notConfirmed(pwOutcomeProtocol)
			}
			seen, verdict = true, h.GetPasswordChange()
		}
	}
	if verdict == nil {
		return notConfirmed(pwOutcomeNoVerdict)
	}
	// A verdict names the object it was read from. A GUID that is not the observed object's is refused
	// whatever the state, and a definite state with no GUID cannot be tied to the object.
	g := verdict.GetObjectGuid().GetValue()
	definite := verdict.GetState() != connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_NOT_CONFIRMED &&
		verdict.GetState() != connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_UNSPECIFIED
	if (len(g) == 16 && textOf(g) != string(o.Object)) || (definite && len(g) != 16) {
		return notConfirmed(pwOutcomeMismatch)
	}
	switch verdict.GetState() {
	case connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_BLOCKED:
		return sd.PasswordChangeBlocked, sd.PasswordChangeBlocked.String()
	case connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_BLOCKED_ONE_ACE:
		return sd.PasswordChangeBlockedOneACE, sd.PasswordChangeBlockedOneACE.String()
	case connectorv1.PasswordChangeState_PASSWORD_CHANGE_STATE_NO_DENY_ACE:
		return sd.PasswordChangeNoDenyACE, sd.PasswordChangeNoDenyACE.String()
	}
	if c := verdict.GetErrorCode(); c != connectorv1.ErrorCode_ERROR_CODE_UNSPECIFIED {
		return notConfirmed(pwOutcomeCodePre + c.String())
	}
	return notConfirmed(sd.PasswordChangeNotConfirmed.String())
}
