package defstore

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
)

// Detail is one definition as it stands: its draft and its published version, each if there is one.
type Detail struct {
	ID        string
	Draft     *definitions.Draft
	Published *definitions.Published
}

// Get returns a definition. One with only archived versions has neither part; one with no row at all
// is ErrNotFound.
func Get(ctx context.Context, tx dbstore.Tx, tenant, id string) (Detail, error) {
	const q = `SELECT state, version, revision, releases_holds, body::text FROM public.workflow_definitions
  WHERE tenant_id = $1::uuid AND definition_id = $2::uuid ORDER BY version`
	rows, err := tx.Query(ctx, q, tenant, id)
	if err != nil {
		return Detail{}, fmt.Errorf("workflow definition: read: %w", err)
	}
	defer rows.Close()
	out, found := Detail{ID: id}, false
	for rows.Next() {
		var state, body string
		var version, revision int
		var releases bool
		if err := rows.Scan(&state, &version, &revision, &releases, &body); err != nil {
			return Detail{}, fmt.Errorf("workflow definition: read: %w", err)
		}
		found = true
		if state == "archived" {
			continue
		}
		d, err := definitions.Decode([]byte(body))
		if err != nil {
			return Detail{}, err
		}
		if state == "draft" {
			out.Draft = &definitions.Draft{ID: id, Revision: revision, Definition: d}
		} else {
			out.Published = &definitions.Published{ID: id, Version: version, ReleasesHolds: releases, Definition: d}
		}
	}
	if err := rows.Err(); err != nil {
		return Detail{}, fmt.Errorf("workflow definition: read: %w", err)
	}
	if !found {
		return Detail{}, ErrNotFound
	}
	return out, nil
}

// Summary is one row of the definition list. Name and Order are the draft's when there is one, else
// the latest version's.
type Summary struct {
	ID               string
	Name             string
	Order            int
	HasDraft         bool
	PublishedVersion int // 0: none
	LatestVersion    int // 0: never published
}

// After is the last row of the previous page.
type After struct {
	Order int
	ID    string
}

// List returns up to limit definitions by order then id, after the given row.
func List(ctx context.Context, tx dbstore.Tx, tenant string, after *After, limit int) ([]Summary, error) {
	const q = `SELECT definition_id::text, name, match_order, has_draft, published_version, latest_version FROM (
    SELECT DISTINCT ON (definition_id) definition_id, name, match_order,
      bool_or(state = 'draft') OVER d AS has_draft,
      coalesce(max(version) FILTER (WHERE state = 'published') OVER d, 0) AS published_version,
      max(version) OVER d AS latest_version
    FROM public.workflow_definitions
    WHERE tenant_id = $1::uuid
    WINDOW d AS (PARTITION BY definition_id)
    ORDER BY definition_id, (state = 'draft') DESC, version DESC) s
  WHERE $2::integer IS NULL OR (match_order, definition_id) > ($2::integer, $3::uuid)
  ORDER BY match_order, definition_id LIMIT $4`
	var order, id any
	if after != nil {
		order, id = after.Order, after.ID
	}
	rows, err := tx.Query(ctx, q, tenant, order, id, limit)
	if err != nil {
		return nil, fmt.Errorf("workflow definition: list: %w", err)
	}
	defer rows.Close()
	var out []Summary
	for rows.Next() {
		var s Summary
		if err := rows.Scan(&s.ID, &s.Name, &s.Order, &s.HasDraft, &s.PublishedVersion, &s.LatestVersion); err != nil {
			return nil, fmt.Errorf("workflow definition: list: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workflow definition: list: %w", err)
	}
	return out, nil
}
