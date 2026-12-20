// Package poc1ldap is the read-back and cleanup helper of the POC #1 proof (M2d-F6). It finds the
// accounts of one run by sAMAccountName under one target OU and deletes exactly those. It builds
// every filter with ldapfilter and every DN with dn: no string is formatted into either, and it
// imports no LDAP library (the directory is reached through Directory; the lab adapter is
// labadmin.Admin.SearchDNs and DeleteDN). It is test support: product code must not import it.
package poc1ldap

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
)

// Directory is the part of a directory session the helper needs.
type Directory interface {
	// SearchDNs returns the DNs of the entries below base that match filter (a rendered filter).
	SearchDNs(ctx context.Context, base string, filter ldapfilter.FilterString) ([]string, error)
	// DeleteDN removes the one leaf entry at dn.
	DeleteDN(ctx context.Context, dn string) error
}

// batch is how many names one filter holds; it keeps a filter far below ldapfilter.MaxNodes.
const batch = 100

// Errors of the helper. Callers match them with errors.Is.
var (
	ErrTargetOU = errors.New("poc1ldap: the target OU is not a usable DN")
	ErrNames    = errors.New("poc1ldap: invalid run name list")
)

// Helper reads back and cleans up the accounts of one run. Schema must allow sAMAccountName and
// objectClass.
type Helper struct {
	Dir      Directory
	Schema   *ldapfilter.Schema
	TargetOU dn.DN
}

// New parses the target OU strictly and refuses a root or a single-RDN base.
func New(d Directory, sc *ldapfilter.Schema, targetOU string) (*Helper, error) {
	ou, err := dn.Parse(targetOU, dn.Strict)
	if err != nil || ou.Len() < 2 || d == nil || sc == nil {
		return nil, ErrTargetOU
	}
	return &Helper{Dir: d, Schema: sc, TargetOU: ou}, nil
}

// Found is the outcome of a read-back.
type Found struct {
	// DNs are the matches whose parent equals the target OU, in the order returned.
	DNs []string
	// Outside counts matches the directory returned from elsewhere below the OU; they are neither
	// returned in DNs nor ever deleted.
	Outside int
}

// Find returns the DNs of the accounts named by sams (the run-prefixed sAMAccountNames) that sit
// directly in the target OU.
func (h *Helper) Find(ctx context.Context, sams []string) (Found, error) {
	if err := checkNames(sams); err != nil {
		return Found{}, err
	}
	class, err := ldapfilter.ParseAttrName("objectClass", h.Schema)
	if err != nil {
		return Found{}, err
	}
	sam, err := ldapfilter.ParseAttrName("sAMAccountName", h.Schema)
	if err != nil {
		return Found{}, err
	}
	var out Found
	for start := 0; start < len(sams); start += batch {
		part := sams[start:min(start+batch, len(sams))]
		names := make([]ldapfilter.Filter, len(part))
		for i, s := range part {
			names[i] = ldapfilter.Eq(sam, ldapfilter.String(s))
		}
		f, err := ldapfilter.Render(ldapfilter.And(ldapfilter.Eq(class, ldapfilter.String("user")), ldapfilter.Or(names...)), h.Schema)
		if err != nil {
			return Found{}, err
		}
		got, err := h.Dir.SearchDNs(ctx, h.TargetOU.String(), f)
		if err != nil {
			return Found{}, fmt.Errorf("poc1ldap: search: %w", err)
		}
		for _, s := range got {
			d, err := dn.Parse(s, dn.Strict)
			if err != nil || !d.Parent().Equal(h.TargetOU) {
				out.Outside++
				continue
			}
			out.DNs = append(out.DNs, s)
		}
	}
	return out, nil
}

// Cleanup deletes the accounts Find returns and nothing else. It keeps going after a failed delete
// and returns the DNs it removed together with the joined errors.
func (h *Helper) Cleanup(ctx context.Context, sams []string) (deleted []string, err error) {
	f, err := h.Find(ctx, sams)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, d := range f.DNs {
		if e := h.Dir.DeleteDN(ctx, d); e != nil {
			errs = append(errs, fmt.Errorf("poc1ldap: delete: %w", e))
			continue
		}
		deleted = append(deleted, d)
	}
	return deleted, errors.Join(errs...)
}

func checkNames(sams []string) error {
	if len(sams) == 0 {
		return fmt.Errorf("%w: empty", ErrNames)
	}
	seen := make(map[string]struct{}, len(sams))
	for _, s := range sams {
		k := strings.ToLower(s)
		if _, dup := seen[k]; dup || s == "" || len([]rune(s)) > 20 {
			return fmt.Errorf("%w: empty, repeated or longer than 20 characters", ErrNames)
		}
		seen[k] = struct{}{}
	}
	return nil
}
