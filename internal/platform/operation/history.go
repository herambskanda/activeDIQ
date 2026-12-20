package operation

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The write history rule 8 (b), (d) and (e) read. It comes from the operations and their steps, so it
// sees only what was done through activeDIQ. A step counts once its write may have happened; the
// window is the step's own time, never the operation's.

// The names the history matches, lower-case and without the "<op>:" prefix writechange puts on an
// update or create edit (see historyAttr). A new write kind that sets a credential, mail, UPN or a
// group member under another name must be added here (fitness-operation).
var (
	// HistoryCredentialAttrs set or reset a password. The AD password attribute is not listed: its name
	// belongs to the directory layer, which passes it to WriteHistory.
	HistoryCredentialAttrs = []string{"userpassword", "passwordprofile", "~secret"}
	// HistoryBindingAttrs are the sign-in binding attributes.
	HistoryBindingAttrs = []string{"userprincipalname", "mail", "altsecurityidentities"}
	// HistoryMemberAttrs name a group member.
	HistoryMemberAttrs = []string{"~member", "member"}
)

// historyOps matches the edit prefixes of writechange's Diff names, lower-case. The SQL pre-filter and
// historyAttr both use it.
const historyOps = `^(set|clear|add|remove):`

var (
	historyOpPrefix = regexp.MustCompile(historyOps)
	historyGUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// historyAttr splits a Diff name into its edit prefix ("" when it has none) and the lower-case name.
func historyAttr(label string) (op, name string) {
	label = strings.ToLower(label)
	op = historyOpPrefix.FindString(label)
	return op, label[len(op):]
}

// historyMember is the GUID a member value names: bare under "~member", tagged "g:" or "s:" in an
// edit. false means the value names the member some other way, such as by DN.
func historyMember(v string) (string, bool) {
	v = strings.ToLower(v)
	if rest, ok := strings.CutPrefix(v, "g:"); ok {
		v = rest
	} else {
		v = strings.TrimPrefix(v, "s:")
	}
	return v, historyGUID.MatchString(v)
}

const (
	// kindMemberRemove is the one kind whose member value is not an add (writechange.KeyGroupMemberRemove).
	kindMemberRemove = "ad.group.removeMember"
	// kindRoleUpdate is delegation's role edit Action.
	kindRoleUpdate = "delegation.role.update"
)

// HistoryWrite is one directory step that set a credential or a sign-in binding, or added members.
type HistoryWrite struct {
	Requester authority.PrincipalID
	Via       []authority.PrincipalID
	// Connection and Object are the object written (for a member add, the group), lower-case.
	Connection, Object string
	Members            []string // the members added, lower-case GUIDs
	Credential         bool
	Binding            bool
	// Unresolved: the object or a member is known only as a request Subject or a create whose GUID was
	// never recorded. The reader must not treat it as "not this object".
	Unresolved bool
}

// By reports whether p is the requester of the write or a principal it acted through.
func (w HistoryWrite) By(p authority.PrincipalID) bool {
	return w.Requester == p || slices.Contains(w.Via, p)
}

// RoleEdit is one edit of a role's permissions.
type RoleEdit struct {
	Requester authority.PrincipalID
	Via       []authority.PrincipalID
	Role      string
	// AddsApprove: the edit added operation.approve.
	AddsApprove bool
	At          time.Time
}

// By reports whether p is the requester of the edit or a principal it acted through.
func (e RoleEdit) By(p authority.PrincipalID) bool {
	return e.Requester == p || slices.Contains(e.Via, p)
}

// historyPlan is the part of a stored StepPlan the history reads.
type historyPlan struct {
	Target      authority.TargetRef
	Kind        string
	Diff        []Change
	Subject     string
	FromSubject string
}

type historyRow struct {
	requester  string
	via        []authority.PrincipalID
	operation  string
	item, step int
	credential bool
	plan       historyPlan
	at         time.Time
}

// Both queries keep only the steps whose write may have happened.
const (
	sqlWriteHistory = `SELECT o.requester_id, o.via::text, s.operation_id::text, s.item_no, s.step_no, s.credential, s.plan::text, s.updated_at
FROM public.operation_steps s
JOIN public.operations o ON o.tenant_id = s.tenant_id AND o.id = s.operation_id
WHERE s.tenant_id = $1::uuid AND (s.state IN ('applying', 'applied', 'verified', 'verify_failed', 'failed', 'undone') OR (s.state = 'planned' AND s.attempt > 0))
AND s.updated_at >= $2 AND (s.credential OR (s.plan->>'FromSubject') IS NOT NULL OR EXISTS (
  SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(s.plan->'Diff') = 'array' THEN s.plan->'Diff' ELSE '[]'::jsonb END) d
  WHERE regexp_replace(lower(d->>'Attribute'), $4, '') = ANY($3::text[]) OR d->>'Secret' = 'true'))`

	sqlRoleEdits = `SELECT o.requester_id, o.via::text, s.operation_id::text, s.item_no, s.step_no, s.credential, s.plan::text, s.updated_at
FROM public.operation_steps s
JOIN public.operations o ON o.tenant_id = s.tenant_id AND o.id = s.operation_id
WHERE s.tenant_id = $1::uuid AND (s.state IN ('applying', 'applied', 'verified', 'verify_failed', 'failed', 'undone') OR (s.state = 'planned' AND s.attempt > 0))
AND s.plan->>'Kind' = $2`
)

// historyRows reads the rows of one of the two history queries and closes them.
func historyRows(rows store.Rows, err error) ([]historyRow, error) {
	if err != nil {
		return nil, fmt.Errorf("operation: reading write history: %w", err)
	}
	defer rows.Close()
	var out []historyRow
	for rows.Next() {
		var (
			r         historyRow
			via, plan string
			chain     []authority.Principal // stored without json tags
		)
		if err := rows.Scan(&r.requester, &via, &r.operation, &r.item, &r.step, &r.credential, &plan, &r.at); err != nil {
			return nil, fmt.Errorf("operation: reading write history: %w", err)
		}
		if err := json.Unmarshal([]byte(via), &chain); err != nil {
			return nil, fmt.Errorf("operation: decoding the chain of a past operation: %w", err)
		}
		for _, p := range chain {
			r.via = append(r.via, p.ID)
		}
		if err := json.Unmarshal([]byte(plan), &r.plan); err != nil {
			return nil, fmt.Errorf("operation: decoding a past step plan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("operation: reading write history: %w", err)
	}
	return out, nil
}

// WriteHistory returns every step since `since` that may have set a credential or a sign-in binding,
// or added a group member. passwordAttr is the directory's password attribute, a credential like
// HistoryCredentialAttrs; it is required. tx must be a tenant transaction of t.
func WriteHistory(ctx context.Context, tx store.Tx, t tenant.ID, since time.Time, passwordAttr string) ([]HistoryWrite, error) {
	if t.IsZero() {
		return nil, fmt.Errorf("operation: write history: no tenant")
	}
	if passwordAttr == "" {
		return nil, fmt.Errorf("operation: write history: no password attribute")
	}
	credentials := append([]string{strings.ToLower(passwordAttr)}, HistoryCredentialAttrs...)
	names := slices.Concat(credentials, HistoryBindingAttrs, HistoryMemberAttrs)
	rows, err := historyRows(tx.Query(ctx, sqlWriteHistory, t.String(), since, names, historyOps))
	if err != nil {
		return nil, err
	}
	var out []HistoryWrite
	for _, r := range rows {
		w := HistoryWrite{Requester: authority.PrincipalID(r.requester), Via: r.via, Credential: r.credential,
			Connection: strings.ToLower(r.plan.Target.Connection), Object: strings.ToLower(r.plan.Target.GUID)}
		// bound is the object this step's Subject stands for, looked up once and only when needed.
		var bound string
		lookup := func() (string, error) {
			if bound != "" {
				return bound, nil
			}
			var err error
			bound, err = createdBy(ctx, tx, t, r)
			return bound, err
		}
		add := func(v string) {
			if v != "" {
				w.Members = append(w.Members, strings.ToLower(v))
			}
		}
		for _, c := range r.plan.Diff {
			op, name := historyAttr(c.Attribute)
			switch {
			case slices.Contains(HistoryBindingAttrs, name):
				w.Binding = true
			case slices.Contains(HistoryMemberAttrs, name):
				if r.plan.Kind != kindMemberRemove && op != "remove:" {
					for _, v := range c.After {
						id, ok := historyMember(v)
						if ok {
							add(id)
						}
						w.Unresolved = w.Unresolved || !ok
					}
				}
			case c.Secret || slices.Contains(credentials, name):
				w.Credential = true
			}
		}
		if attr, ok := strings.CutPrefix(r.plan.FromSubject, "value:"); ok {
			attr = strings.ToLower(attr)
			switch {
			case slices.Contains(HistoryMemberAttrs, attr) && r.plan.Kind != kindMemberRemove:
				id, err := lookup()
				if err != nil {
					return nil, err
				}
				add(id)
				w.Unresolved = w.Unresolved || id == ""
			case slices.Contains(HistoryBindingAttrs, attr):
				w.Binding = true
			}
		}
		if !w.Credential && !w.Binding && len(w.Members) == 0 && !w.Unresolved {
			continue
		}
		// A create has no GUID in its plan, and a step on its Subject's object has none either.
		if w.Object == "" || r.plan.FromSubject == "target" {
			id, err := lookup()
			if err != nil {
				return nil, err
			}
			w.Object = strings.ToLower(id)
			w.Unresolved = w.Unresolved || id == ""
		}
		out = append(out, w)
	}
	return out, nil
}

// createdBy is the object a step's own create made, or else the create of its Subject in the same
// operation; "" when neither was recorded (operation_directory_refs holds verified creates only).
func createdBy(ctx context.Context, tx store.Tx, t tenant.ID, r historyRow) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT f.object_guid::text
FROM public.operation_directory_refs f
JOIN public.operation_steps c ON c.tenant_id = f.tenant_id AND c.operation_id = f.operation_id AND c.item_no = f.item_no AND c.step_no = f.step_no
WHERE f.tenant_id = $1::uuid AND f.operation_id = $2::uuid AND f.kind = 'create'
  AND ((f.item_no = $3 AND f.step_no = $4) OR ($5 <> '' AND c.plan->>'Subject' = $5))
ORDER BY f.item_no, f.step_no LIMIT 1`, t.String(), r.operation, r.item, r.step, r.plan.Subject).Scan(&id)
	if store.IsNoRows(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("operation: reading a created object: %w", err)
	}
	return id, nil
}

// RoleEdits returns every role permission edit ever made through activeDIQ: a removed permission
// still counts for the grants made while the role held it. tx must be a tenant transaction of t.
func RoleEdits(ctx context.Context, tx store.Tx, t tenant.ID) ([]RoleEdit, error) {
	if t.IsZero() {
		return nil, fmt.Errorf("operation: role edits: no tenant")
	}
	rows, err := historyRows(tx.Query(ctx, sqlRoleEdits, t.String(), kindRoleUpdate))
	if err != nil {
		return nil, err
	}
	var out []RoleEdit
	for _, r := range rows {
		e := RoleEdit{Requester: authority.PrincipalID(r.requester), Via: r.via, Role: strings.ToLower(r.plan.Target.GUID), At: r.at}
		if e.Role == "" {
			return nil, fmt.Errorf("operation: a past role edit names no role")
		}
		for _, c := range r.plan.Diff {
			if c.Attribute == "permissions" && slices.Contains(c.After, string(PermApprove)) && !slices.Contains(c.Before, string(PermApprove)) {
				e.AddsApprove = true
			}
		}
		out = append(out, e)
	}
	return out, nil
}
