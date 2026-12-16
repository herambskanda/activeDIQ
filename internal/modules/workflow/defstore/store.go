// Package defstore keeps WorkflowDefinition versions (migration 0137). A write takes a step.Step and
// runs in its transaction (ADR-0005 rule 10): a definition changes only through an Action.
package defstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.workflow_definitions", Entity: "DM-64", Kind: tablekind.Tenant})

var (
	// ErrNotFound is returned for a definition or version that is not there.
	ErrNotFound = errors.New("workflow definition: not found")
	// ErrStale is returned when the draft is not at the revision the caller read (412).
	ErrStale = errors.New("workflow definition: draft changed")
	// ErrDraftExists is returned when the definition already has a draft.
	ErrDraftExists = errors.New("workflow definition: draft exists")
	// ErrOrderClash is returned when another published definition holds the order.
	ErrOrderClash = errors.New("workflow definition: order_clash")
)

const uniqueViolation = "23505"

func constraint(err error, name string) bool {
	state, _, violated := dbstore.SQLConstraint(err)
	return state == uniqueViolation && violated == name
}

// CreateDraft stores the first draft of a definition, or the draft of its next version.
func CreateDraft(ctx context.Context, st step.Step, tenant, id string, body []byte, by string) error {
	if err := st.Valid(); err != nil {
		return err
	}
	return createDraft(ctx, st.Tx(), tenant, id, body, by)
}

func createDraft(ctx context.Context, tx dbstore.Tx, tenant, id string, body []byte, by string) error {
	d, err := definitions.Decode(body)
	if err != nil {
		return err
	}
	// The revision starts above every earlier one of the definition, so an ETag of a published draft
	// never matches the next one.
	const q = `INSERT INTO public.workflow_definitions (tenant_id, definition_id, version, state, name, match_order, body, updated_by, revision)
  VALUES ($1::uuid, $2::uuid, 0, 'draft', $3, $4, $5::jsonb, $6, 1 + coalesce(
    (SELECT max(o.revision) FROM public.workflow_definitions o WHERE o.tenant_id = $1::uuid AND o.definition_id = $2::uuid), 0))`
	if _, err := tx.Exec(ctx, q, tenant, id, d.Name, d.Order, string(body), by); err != nil {
		if constraint(err, "workflow_definitions_pkey") {
			return ErrDraftExists
		}
		return fmt.Errorf("workflow definition: create draft: %w", err)
	}
	return nil
}

// GetDraft returns the draft with its revision.
func GetDraft(ctx context.Context, tx dbstore.Tx, tenant, id string) (definitions.Draft, error) {
	const q = `SELECT revision, body::text FROM public.workflow_definitions
  WHERE tenant_id = $1::uuid AND definition_id = $2::uuid AND version = 0`
	d := definitions.Draft{ID: id}
	var body string
	if err := tx.QueryRow(ctx, q, tenant, id).Scan(&d.Revision, &body); err != nil {
		if dbstore.IsNoRows(err) {
			return definitions.Draft{}, ErrNotFound
		}
		return definitions.Draft{}, fmt.Errorf("workflow definition: read draft: %w", err)
	}
	var err error
	d.Definition, err = definitions.Decode([]byte(body))
	return d, err
}

// UpdateDraft replaces the draft read at revision.
func UpdateDraft(ctx context.Context, st step.Step, tenant, id string, revision int, body []byte, by string) error {
	if err := st.Valid(); err != nil {
		return err
	}
	return updateDraft(ctx, st.Tx(), tenant, id, revision, body, by)
}

func updateDraft(ctx context.Context, tx dbstore.Tx, tenant, id string, revision int, body []byte, by string) error {
	d, err := definitions.Decode(body)
	if err != nil {
		return err
	}
	const q = `UPDATE public.workflow_definitions
  SET name = $4, match_order = $5, body = $6::jsonb, updated_by = $7, updated_at = now(), revision = revision + 1
  WHERE tenant_id = $1::uuid AND definition_id = $2::uuid AND version = 0 AND revision = $3`
	tag, err := tx.Exec(ctx, q, tenant, id, revision, d.Name, d.Order, string(body), by)
	if err != nil {
		return fmt.Errorf("workflow definition: update draft: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrStale
	}
	return nil
}

// DeleteDraft removes the draft read at revision. Published and archived versions stay.
func DeleteDraft(ctx context.Context, st step.Step, tenant, id string, revision int) error {
	if err := st.Valid(); err != nil {
		return err
	}
	return deleteDraft(ctx, st.Tx(), tenant, id, revision)
}

func deleteDraft(ctx context.Context, tx dbstore.Tx, tenant, id string, revision int) error {
	const q = `DELETE FROM public.workflow_definitions
  WHERE tenant_id = $1::uuid AND definition_id = $2::uuid AND version = 0 AND revision = $3`
	tag, err := tx.Exec(ctx, q, tenant, id, revision)
	if err != nil {
		return fmt.Errorf("workflow definition: delete draft: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrStale
	}
	return nil
}

// Publish makes the reviewed draft the next version and archives the version it supersedes. Any
// error must fail the step: the supersede has already happened by then.
func Publish(ctx context.Context, st step.Step, tenant string, v definitions.Validated, by string) (int, error) {
	if err := st.Valid(); err != nil {
		return 0, err
	}
	return publish(ctx, st.Tx(), tenant, v, by)
}

func publish(ctx context.Context, tx dbstore.Tx, tenant string, v definitions.Validated, by string) (int, error) {
	if v.ID() == "" {
		return 0, definitions.ErrRefused
	}
	// Refuse before superseding: a caller that swallowed a later refusal would commit with nothing
	// published. (A concurrent order clash is a unique violation, which aborts the transaction.)
	def := v.Definition()
	const lock = `SELECT revision, EXISTS (SELECT 1 FROM public.workflow_definitions o
    WHERE o.tenant_id = d.tenant_id AND o.definition_id <> d.definition_id AND o.state = 'published' AND o.match_order = $3)
  FROM public.workflow_definitions d
  WHERE d.tenant_id = $1::uuid AND d.definition_id = $2::uuid AND d.version = 0 FOR UPDATE`
	var revision int
	var clash bool
	switch err := tx.QueryRow(ctx, lock, tenant, v.ID(), def.Order).Scan(&revision, &clash); {
	case dbstore.IsNoRows(err):
		return 0, ErrStale
	case err != nil:
		return 0, fmt.Errorf("workflow definition: lock draft: %w", err)
	case revision != v.Revision():
		return 0, ErrStale
	case clash:
		return 0, ErrOrderClash
	}
	if _, err := archivePublished(ctx, tx, tenant, v.ID(), by); err != nil {
		return 0, err
	}
	const q = `UPDATE public.workflow_definitions d
  SET state = 'published', name = $4, match_order = $5, body = $6::jsonb, published_by = $7, published_at = now(),
      releases_holds = $8, updated_by = $7, updated_at = now(),
      version = (SELECT max(o.version) + 1 FROM public.workflow_definitions o
                 WHERE o.tenant_id = d.tenant_id AND o.definition_id = d.definition_id)
  WHERE d.tenant_id = $1::uuid AND d.definition_id = $2::uuid AND d.version = 0 AND d.revision = $3
  RETURNING d.version`
	var version int
	err := tx.QueryRow(ctx, q, tenant, v.ID(), v.Revision(), def.Name, def.Order, string(v.Body()), by, v.ReleasesHolds()).Scan(&version)
	switch {
	case dbstore.IsNoRows(err):
		return 0, ErrStale
	case constraint(err, "workflow_definitions_order"):
		return 0, ErrOrderClash
	case err != nil:
		return 0, fmt.Errorf("workflow definition: publish: %w", err)
	}
	return version, nil
}

// Archive ends the published version. Open Requests keep their pinned version.
func Archive(ctx context.Context, st step.Step, tenant, id, by string) error {
	if err := st.Valid(); err != nil {
		return err
	}
	return archive(ctx, st.Tx(), tenant, id, by)
}

func archive(ctx context.Context, tx dbstore.Tx, tenant, id, by string) error {
	n, err := archivePublished(ctx, tx, tenant, id, by)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func archivePublished(ctx context.Context, tx dbstore.Tx, tenant, id, by string) (int64, error) {
	const q = `UPDATE public.workflow_definitions
  SET state = 'archived', archived_by = $3, archived_at = now(), updated_by = $3, updated_at = now()
  WHERE tenant_id = $1::uuid AND definition_id = $2::uuid AND state = 'published'`
	tag, err := tx.Exec(ctx, q, tenant, id, by)
	if err != nil {
		return 0, fmt.Errorf("workflow definition: archive: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Pinned returns the version a Request pins, published or since archived; never a draft.
func Pinned(ctx context.Context, tx dbstore.Tx, tenant, id string, version int) (definitions.Published, error) {
	const q = `SELECT releases_holds, body::text FROM public.workflow_definitions
  WHERE tenant_id = $1::uuid AND definition_id = $2::uuid AND version = $3 AND state <> 'draft'`
	var body string
	var releases bool
	if err := tx.QueryRow(ctx, q, tenant, id, version).Scan(&releases, &body); err != nil {
		if dbstore.IsNoRows(err) {
			return definitions.Published{}, ErrNotFound
		}
		return definitions.Published{}, fmt.Errorf("workflow definition: read version: %w", err)
	}
	d, err := definitions.Decode([]byte(body))
	if err != nil {
		return definitions.Published{}, err
	}
	return definitions.Published{ID: id, Version: version, ReleasesHolds: releases, Definition: d}, nil
}

// ListPublished returns the versions that govern new Requests, in match order. A body that does not
// decode fails the list: skipping it could let an operation through unheld.
func ListPublished(ctx context.Context, tx dbstore.Tx, tenant string) ([]definitions.Published, error) {
	const q = `SELECT definition_id::text, version, releases_holds, body::text FROM public.workflow_definitions
  WHERE tenant_id = $1::uuid AND state = 'published' ORDER BY match_order`
	rows, err := tx.Query(ctx, q, tenant)
	if err != nil {
		return nil, fmt.Errorf("workflow definition: list: %w", err)
	}
	defer rows.Close()
	var out []definitions.Published
	for rows.Next() {
		var p definitions.Published
		var body string
		if err := rows.Scan(&p.ID, &p.Version, &p.ReleasesHolds, &body); err != nil {
			return nil, fmt.Errorf("workflow definition: list: %w", err)
		}
		if p.Definition, err = definitions.Decode([]byte(body)); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workflow definition: list: %w", err)
	}
	return out, nil
}
