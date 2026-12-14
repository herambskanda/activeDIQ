package inventory

import (
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

// The anchors of the history statement name directory_objects columns, as the search and tree sources do; they
// live in this file so the files that read the history (object_changes.go) name no table and no scope column.

// NewObjectHistoryReader registers the history source against the live schema, as the search source is.
func NewObjectHistoryReader(sch reportsql.Schema) (*ObjectHistoryReader, error) {
	obj := func(id report.AnchorID, mode report.AnchorMode) report.Anchor {
		return report.Anchor{ID: id, Table: "directory_objects", Mode: mode, Project: idents("connection_id", "object_guid"),
			Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}
	}
	src, err := reportsql.NewObjectHistorySource(sch, obj("obj", report.RowAnchor), obj("mem", report.FilterAnchor))
	if err != nil {
		return nil, fmt.Errorf("inventory: object history source: %w", err)
	}
	return &ObjectHistoryReader{src: src}, nil
}
