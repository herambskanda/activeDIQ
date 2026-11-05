package ad

import (
	"context"
	"errors"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/dn"
)

// ModifySender sends the one ModifyRequest a write kind builds (internal/connector/write/ops, the only
// place the write fitness function TM-F-T0GUARD allows one). dn is the GUID-addressed DN of the
// object the decide callback accepted.
type ModifySender func(m Modifier, dn string) error

// ReadModify is the session half of a single-object compare-and-set write. Under one hold of the
// session lock, so on the one DC this session is bound to, it:
//
//  1. reads the object by ref with attrs (objectGUID is always added), a base-scope search;
//  2. calls decide with that fresh entry. decide returns nil, nil when there is nothing to send (the
//     state is already the requested one), a sender to write, or an error that refuses the write
//     (nothing is sent);
//  3. sends through the sender, addressed by the objectGUID just read, so a rename or replacement
//     between the read and the Modify cannot redirect it.
//
// sent is true only when the Modify was sent and the DC accepted it. A DC that rejects the request
// because the planned old value is no longer there (noSuchAttribute, attributeOrValueExists) is
// CodeTargetChanged: the compare-and-set lost. Errors are value-free codes.
func (s *Session) ReadModify(ctx context.Context, ref dn.ObjectRef, attrs []string, decide func(*Entry) (ModifySender, error)) (sent bool, err error) {
	if decide == nil {
		return false, fail(CodeInvalidArgument, "no decision", nil)
	}
	base, err := ref.ForRequest()
	if err != nil {
		return false, fail(CodeInvalidArgument, "object reference", err)
	}
	names, err := s.checkAttrs(append([]string{"objectGUID"}, attrs...), true)
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return false, fail(CodeUnreachable, "session closed", nil)
	}
	stop := s.watch(ctx, s.conn)
	defer stop()

	res, err := s.searchOnceLocked(ctx, base, ldap.ScopeBaseObject, objectClassPresent, names, nil)
	if err != nil {
		return false, err
	}
	if len(res.Entries) != 1 {
		return false, fail(CodeObjectNotFound, "", nil)
	}
	ent := newEntry(res.Entries[0].DN)
	asked := make(map[string]struct{}, len(names))
	for _, n := range names {
		asked[strings.ToLower(n)] = struct{}{}
	}
	absorbEntry(ent, map[string]int{}, asked, res.Entries[0])
	g, err := ent.GUID()
	if err != nil {
		return false, err
	}
	send, err := decide(ent)
	if err != nil || send == nil {
		return false, err
	}
	target, err := dn.GUIDRef(g).ForRequest()
	if err != nil {
		return false, fail(CodeInvalidArgument, "object reference", err)
	}
	if err := send(s.conn, target); err != nil {
		return false, mapModifyErr(ctx, err)
	}
	return true, nil
}

func mapModifyErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fail(CodeCanceled, "", ctx.Err())
	}
	var le *ldap.Error
	if errors.As(err, &le) {
		switch le.ResultCode {
		case ldap.LDAPResultInsufficientAccessRights:
			return fail(CodeInsufficientRights, "", nil)
		case ldap.LDAPResultNoSuchObject:
			return fail(CodeObjectNotFound, "", nil)
		case ldap.LDAPResultReferral:
			return fail(CodeUnexpectedReferral, "", nil)
		case ldap.LDAPResultNoSuchAttribute, ldap.LDAPResultAttributeOrValueExists:
			return fail(CodeTargetChanged, "", nil)
		}
		return fail(CodeProtocol, ldapCode(err), nil)
	}
	return fail(CodeUnreachable, ldapCode(err), nil)
}
