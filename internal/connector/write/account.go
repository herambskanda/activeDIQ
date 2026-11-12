package write

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/connector/write/ops"
	"github.com/skenzeriq/activediq/internal/directory/attr/flags"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// The digest keys of kinds 8 to 10 (contract §8.10.1). They are compile-time constants and the same
// strings internal/directory/client.kindTable holds; a test in each package pins them.
const (
	DigestUserUnlock     = "ad.user.unlock"
	DigestAccountEnable  = "ad.account.enable"
	DigestAccountDisable = "ad.account.disable"
)

// AccountSession is what the account kinds need from a directory session; *ad.Session is the
// implementation. Reads and the single Modify happen under one hold of the session's lock, on the one
// DC the session is bound to.
type AccountSession interface {
	ReadModify(ctx context.Context, ref dn.ObjectRef, attrs []string, decide func(*ad.Entry) (ad.ModifySender, error)) (bool, error)
}

// AccountSessioner is the optional Provider facet that hands an operation body its session. A provider
// without one (Entra, a test double) makes the account kinds answer PROVIDER_FAILURE.
type AccountSessioner interface{ AccountSession() AccountSession }

// AccountSession implements AccountSessioner. A nil Sess is a nil interface, not a typed nil.
func (p *ADProvider) AccountSession() AccountSession {
	if p == nil || p.Sess == nil {
		return nil
	}
	return p.Sess
}

var accountAttrs = []string{"objectClass", "userAccountControl", "lockoutTime", "uSNChanged"}

func init() {
	operations[connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK] = accountOp(connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK)
	operations[connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE] = accountOp(connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE)
	operations[connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE] = accountOp(connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE)
}

// accountOp is the operation-table row of one of kinds 8 to 10. The three share their reads, their
// class rule and their precondition; they differ in the change arm, the digest key, the attribute the
// §8.9 guard is told about and the write itself.
func accountOp(k connectorv1.WriteKind) WriteOp {
	key, prop := DigestAccountEnable, "userAccountControl"
	switch k {
	case connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK:
		key, prop = DigestUserUnlock, "lockoutTime"
	case connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE:
		key = DigestAccountDisable
	}
	arm := func(c *connectorv1.WriteChange) bool {
		switch k {
		case connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK:
			return c.GetUserUnlock() != nil
		case connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE:
			return c.GetAccountEnable() != nil
		}
		return c.GetAccountDisable() != nil
	}
	return WriteOp{
		// The target is the only object written: lockoutTime and userAccountControl are its own.
		Touched: func(target guid.GUID, c *connectorv1.WriteChange) ([]guid.GUID, error) {
			if !arm(c) {
				return nil, errChangeArm
			}
			return []guid.GUID{target}, nil
		},
		PropertyWrite: func(c *connectorv1.WriteChange) (tier0.PropertyWrite, error) {
			if !arm(c) {
				return tier0.PropertyWrite{}, errChangeArm
			}
			// The class is read live (§8.10.1), so a computer is declared as a user here: both are
			// UPDATE of one attribute, and the AD-plane rule scope is keyed by attribute name.
			return tier0.PropertyWrite{Plane: tier0.PlaneAD, Kind: tier0.WriteUser, Op: tier0.OpUpdate, Keys: []string{prop}}, nil
		},
		Digest: func(req *connectorv1.ApplyRequest) ([]byte, error) {
			if !arm(req.GetChange()) || req.GetKind() != k {
				return nil, errChangeArm
			}
			obj, err := fromWire(req.GetTarget().GetObject())
			if err != nil {
				return nil, err
			}
			nc, err := fromWire(req.GetTarget().GetNcGuid())
			if err != nil {
				return nil, err
			}
			// Class, Parent and RDN stay empty: the class is read live, never taken from the request.
			d := step.Compute(key, authority.TargetRef{
				Connection: req.GetConnection().GetConnectionId(), GUID: wireText(obj), NC: authority.NamingContextID(wireText(nc)),
			}, nil)
			return d[:], nil
		},
		Plan: func(ctx context.Context, a Authorised, req *connectorv1.PlanRequest) (*connectorv1.PlanResponse, error) {
			sess, id, err := accountEnv(a)
			if err != nil {
				return nil, err
			}
			var st accountState
			var rerr *Refusal
			_, err = sess.ReadModify(ctx, dn.GUIDRef(id), accountAttrs, func(e *ad.Entry) (ad.ModifySender, error) {
				st, rerr = readAccount(e, k)
				return nil, nil
			})
			if err != nil {
				return nil, mapSessionErr(err)
			}
			if rerr != nil {
				return nil, rerr
			}
			return &connectorv1.PlanResponse{
				NoOp:         st.done(k),
				Precondition: &connectorv1.TargetPrecondition{UsnChanged: &st.usn, StateDigest: st.digest(id)},
				Before:       st.entry(id),
			}, nil
		},
		Apply: func(ctx context.Context, a Authorised, req *connectorv1.ApplyRequest) (*connectorv1.ApplyResponse, error) {
			sess, id, err := accountEnv(a)
			if err != nil {
				return nil, err
			}
			pre := req.GetPrecondition()
			var rerr *Refusal
			already := false
			sent, err := sess.ReadModify(ctx, dn.GUIDRef(id), accountAttrs, func(e *ad.Entry) (ad.ModifySender, error) {
				var st accountState
				if st, rerr = readAccount(e, k); rerr != nil {
					return nil, nil
				}
				// A retry after success finds the after-state in place (its uSNChanged has moved, so this
				// comes before the precondition): nothing is written (ADR-0005 rule 4).
				if st.done(k) {
					already = true
					return nil, nil
				}
				if pre.UsnChanged == nil || *pre.UsnChanged != st.usn || !bytes.Equal(pre.GetStateDigest(), st.digest(id)) {
					rerr = targetChanged()
					return nil, nil
				}
				if k == connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK {
					return ops.ClearLockout, nil
				}
				want := flags.Change{Clear: []flags.UACFlag{flags.UACAccountDisable}}
				if k == connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE {
					want = flags.Change{Set: []flags.UACFlag{flags.UACAccountDisable}}
				}
				edit, err := st.uac.Apply(want, flags.Privileges{})
				if err != nil {
					rerr = invalid("5", "UACNotSettable", "change")
					return nil, nil
				}
				return ops.SwapUAC(st.rawUAC, edit.New.Encode()), nil
			})
			if err != nil {
				return nil, mapSessionErr(err)
			}
			if rerr != nil {
				return nil, rerr
			}
			resp := &connectorv1.ApplyResponse{Outcome: connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED}
			if sent && !already {
				resp.Outcome = connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED
			}
			return readBack(ctx, sess, id, k, resp)
		},
	}
}

// readBack re-reads the touched attributes on the same session (the same DC) and fills read_back and
// usn_changed_after. A write that landed but whose read-back fails or disagrees is an error, never a
// success: the stored state is unknown and the caller must re-read.
func readBack(ctx context.Context, sess AccountSession, id guid.GUID, k connectorv1.WriteKind, resp *connectorv1.ApplyResponse) (*connectorv1.ApplyResponse, error) {
	var st accountState
	var rerr *Refusal
	_, err := sess.ReadModify(ctx, dn.GUIDRef(id), accountAttrs, func(e *ad.Entry) (ad.ModifySender, error) {
		st, rerr = readAccount(e, k)
		return nil, nil
	})
	if err != nil || rerr != nil || !st.done(k) {
		return nil, newRefusal(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "9", "write could not be confirmed")
	}
	resp.UsnChangedAfter = &st.usn
	resp.ReadBack = st.entry(id)
	return resp, nil
}

var errChangeArm = newRefusal(connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "5", "invalid request")

func targetChanged() *Refusal {
	return newRefusal(connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "7", "target changed since the plan")
}

// accountEnv checks the token covers this write, and returns the session and the evaluated target.
func accountEnv(a Authorised) (AccountSession, guid.GUID, error) {
	ev := a.Evaluated()
	if !a.Valid() || len(ev) == 0 || a.DC() == (guid.GUID{}) {
		return nil, guid.GUID{}, newRefusal(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "5", "write not authorised")
	}
	s := a.p.sess
	if s == nil {
		return nil, guid.GUID{}, newRefusal(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "5", "no directory session")
	}
	return s, ev[0], nil
}

func mapSessionErr(err error) error {
	code, retry, msg := connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "directory write failed"
	switch ad.CodeOf(err) {
	case ad.CodeObjectNotFound:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_OBJECT_NOT_FOUND, "object not found"
	case ad.CodeInsufficientRights:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS, "insufficient rights"
	case ad.CodeTargetChanged:
		code, retry, msg = connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "target changed since the plan"
	case ad.CodeUnreachable, ad.CodeCanceled:
		code, retry, msg = connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, connectorv1.RetryAdvice_RETRY_ADVICE_AFTER_REPLAN, "domain controller unreachable"
	case ad.CodeUnexpectedReferral:
		code, msg = connectorv1.ErrorCode_ERROR_CODE_UNEXPECTED_REFERRAL, "unexpected referral"
	}
	return newRefusal(code, retry, "7", msg)
}

// accountState is one live read of the attributes kinds 8 to 10 read or change.
type accountState struct {
	computer bool
	rawUAC   string
	uac      flags.UAC
	lockout  string // raw lockoutTime; "" when absent
	usn      uint64
}

// readAccount decodes the entry and applies the class rule of §8.10.1 as an allow-list on the most
// specific structural class (the last objectClass value): user or inetOrgPerson for kind 8, user,
// inetOrgPerson or computer for 9 and 10. Managed service accounts, delegated MSAs, any other
// computer subclass and everything else are ClassNotAllowed, from the live objectClass.
func readAccount(e *ad.Entry, k connectorv1.WriteKind) (accountState, *Refusal) {
	var st accountState
	classes := e.Strings("objectClass")
	if len(classes) == 0 {
		return st, invalid("5", "ClassNotAllowed", "target")
	}
	switch strings.ToLower(classes[len(classes)-1]) {
	case "user", "inetorgperson":
	case "computer":
		if k == connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK {
			return st, invalid("5", "ClassNotAllowed", "target")
		}
		st.computer = true
	default:
		return st, invalid("5", "ClassNotAllowed", "target")
	}
	raw := e.Raw("userAccountControl")
	usn := e.Raw("uSNChanged")
	if len(raw) != 1 || len(usn) != 1 {
		return st, newRefusal(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "7", "target attributes unreadable")
	}
	var err error
	st.rawUAC = string(raw[0])
	if st.uac, err = flags.DecodeUAC(st.rawUAC); err != nil {
		return st, newRefusal(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "7", "target attributes unreadable")
	}
	if st.usn, err = strconv.ParseUint(string(usn[0]), 10, 64); err != nil {
		return st, newRefusal(connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, connectorv1.RetryAdvice_RETRY_ADVICE_NEVER, "7", "target attributes unreadable")
	}
	if l := e.Raw("lockoutTime"); len(l) == 1 {
		st.lockout = string(l[0])
	}
	return st, nil
}

// done reports whether the after-state of the kind is already in place.
func (s accountState) done(k connectorv1.WriteKind) bool {
	switch k {
	case connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK:
		return s.lockout == "" || s.lockout == "0"
	case connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE:
		return !s.uac.Has(flags.UACAccountDisable)
	}
	return s.uac.Has(flags.UACAccountDisable)
}

// digest is the state_digest of the precondition: SHA-256 over length-prefixed objectGUID, raw
// userAccountControl, raw lockoutTime and uSNChanged.
func (s accountState) digest(id guid.GUID) []byte {
	h := sha256.New()
	put := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	put([]byte("adq-account-state/1"))
	put([]byte(id.String()))
	put([]byte(s.rawUAC))
	put([]byte(s.lockout))
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], s.usn)
	put(u[:])
	return h.Sum(nil)
}

// entry is the touched attributes as a DirectoryEntry (before-state and read-back).
func (s accountState) entry(id guid.GUID) *connectorv1.DirectoryEntry {
	attrs := []*connectorv1.Attribute{{Name: "userAccountControl", Complete: true, Values: []*connectorv1.AttributeValue{
		{Value: &connectorv1.AttributeValue_Text{Text: s.rawUAC}}}}}
	if s.lockout != "" {
		attrs = append(attrs, &connectorv1.Attribute{Name: "lockoutTime", Complete: true, Values: []*connectorv1.AttributeValue{
			{Value: &connectorv1.AttributeValue_Text{Text: s.lockout}}}})
	}
	return &connectorv1.DirectoryEntry{ObjectGuid: toWire(id), Attributes: attrs}
}

// wireText is the canonical RFC 4122 text of a GUID, the form the client's digest uses.
func wireText(g guid.GUID) string {
	b := toWire(g).GetValue()
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, c := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hexd[c>>4], hexd[c&15])
	}
	return string(out)
}
