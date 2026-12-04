package reports

import (
	"context"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/modules/reports/api"
	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

// GetReportRunRowDetail implements api.Handlers (T-1717 contract, T-2551): the docked detail of one row of a
// change-history run. It is read from what the run froze (run.Service.RowDetail), through the run-read gate
// of listReportRunRows; nothing is read from the directory or a dataset.
func (h *Handlers) GetReportRunRowDetail(ctx context.Context, in api.GetReportRunRowDetailInput) (api.GetReportRunRowDetailOutput, error) {
	tid, chain, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	id, err := runID(in.RunID)
	if err != nil {
		return nil, h.problem(run.ErrRunNotFound)
	}
	q := run.RowDetailQuery{RowKey: in.RowKey.String(), Side: "add"}
	if in.Side != nil && *in.Side == api.ReportMembershipSideRemoved {
		q.Side = "remove"
	}
	if in.Cursor != nil {
		q.Cursor = string(*in.Cursor)
	}
	if in.Limit != nil {
		q.Limit = int(*in.Limit)
	}
	d, err := h.Runs.RowDetail(ctx, tid, chain, id, q)
	if err != nil {
		return nil, h.problem(err)
	}
	body, err := detailView(id, in.RowKey, q.Side, d)
	if err != nil {
		h.log().Error("reports: a stored row detail could not be rendered", "run", id.String())
		return nil, apitypes.Internal("")
	}
	return api.GetReportRunRowDetail200{Body: body}, nil
}

func unknownCell() api.ReportCellUnknown { return api.ReportCellUnknown{Kind: "unknown"} }

func detailTime(t apitypes.Timestamp) api.ReportDetailTime {
	return api.ReportDetailTime{Kind: "time", Time: &api.ReportValueTime{Kind: "time", Value: t}}
}

func detailUnknownInt() api.ReportDetailInteger {
	u := unknownCell()
	return api.ReportDetailInteger{Kind: "unknown", Unknown: &u}
}

func detailUnknownTime() api.ReportDetailTime {
	u := unknownCell()
	return api.ReportDetailTime{Kind: "unknown", Unknown: &u}
}

func detailText(s string) api.ReportDetailText {
	if s == "" {
		u := unknownCell()
		return api.ReportDetailText{Kind: "unknown", Unknown: &u}
	}
	return api.ReportDetailText{Kind: "text", Text: &api.ReportCellText{Kind: "text", Value: s}}
}

// domainAndOUPath reads the DNS domain (its DC components) and the container path "domain/OU/OU" from the
// distinguished name last observed. A DN that does not parse yields no domain and no path (unknown), never a
// guess. The leaf RDN is the object itself and is not part of the path.
func domainAndOUPath(dnText string) (domain, ouPath string) {
	d, err := dn.Parse(dnText, dn.Strict)
	if err != nil {
		return "", ""
	}
	var dcs, ous []string
	for i, r := range d.RDNs() { // leaf first
		switch {
		case r.Type() == dn.DC:
			dcs = append(dcs, r.Value())
		case i > 0:
			ous = append(ous, r.Value())
		}
	}
	if len(dcs) == 0 {
		return "", ""
	}
	// dcs and ous are leaf first: the domain reads root last, the path root first
	rev := func(s []string) []string {
		for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
			s[i], s[j] = s[j], s[i]
		}
		return s
	}
	domain = strings.Join(dcs, ".")
	return domain, strings.Join(append([]string{domain}, rev(ous)...), "/")
}

func detailView(id run.ID, rowKey apitypes.UUID, side string, d run.RowDetail) (api.ReportRowDetail, error) {
	f := d.Detail
	guid, err := apitypes.ParseUUID(f.ObjectGUID)
	if err != nil {
		return api.ReportRowDetail{}, err
	}
	domain, ouPath := domainAndOUPath(f.DN)
	obj := api.ReportDetailObject{Name: f.Name, ObjectGUID: guid, Domain: domain, DN: detailText(f.DN), OUPath: detailText(ouPath),
		LogonName: api.ReportDetailText{Kind: "absent", Absent: &api.ReportCellAbsent{Kind: "absent"}}}
	if f.Logon != "" {
		obj.LogonName = detailText(f.Logon)
	}
	var actor api.ReportDetailActor
	if f.Operation == "" {
		actor = api.ReportDetailActor{Kind: "notRecorded", NotRecorded: &api.ReportDetailActorNotRecorded{Kind: "notRecorded"}}
	} else {
		op, err := apitypes.ParseUUID(f.Operation)
		if err != nil {
			return api.ReportRowDetail{}, err
		}
		actor = api.ReportDetailActor{Kind: "activediq", Activediq: &api.ReportDetailActorActiveDiq{Kind: "activediq", Principal: f.Principal, Operation: op}}
	}
	at := ts(f.ObservedAt)
	// The history holds the time activeDIQ observed the change; no originating time and no previous
	// observation is recorded, so the gap is a typed unknown (reports.md §3.3b).
	when := api.ReportDetailWhen{Basis: api.ReportDetailBasisValueObserved, ChangedAt: detailTime(at), ObservedAt: detailTime(at),
		GapMinutes: detailUnknownInt(), ObservationBased: true}

	switch {
	case f.Change == "deleted":
		when.Basis = api.ReportDetailBasisValueLastSeen
		return api.ReportRowDetail{Kind: "removed", Removed: &api.ReportRowDetailRemoved{Kind: "removed", RunID: apitypes.UUID(id), RowKey: rowKey,
			When: when, Object: obj, Actor: actor, DeletedAt: detailTime(at), OnOrBefore: true,
			State: api.ReportRestoreStateValueRemovedRestoreUnknown, RestorableUntil: unknownCell(),
			RestoreUnknownReason: api.ReportRestoreUnknownReasonValueDeletedObjectsNotReadable}}, nil
	case f.Change == "credential":
		return api.ReportRowDetail{Kind: "credential", Credential: &api.ReportRowDetailCredential{Kind: "credential", RunID: apitypes.UUID(id), RowKey: rowKey,
			When: when, Object: obj, Actor: actor}}, nil
	case f.Change == "permissions":
		return api.ReportRowDetail{Kind: "permissions", Permissions: &api.ReportRowDetailPermissions{Kind: "permissions", RunID: apitypes.UUID(id), RowKey: rowKey,
			When: when, Object: obj, Actor: actor, DescriptorRead: false}}, nil
	case f.Added+f.Removed+f.AddedOut+f.RemovedOut > 0:
		items := make([]api.ReportMembershipName, 0, len(d.Names))
		for _, m := range d.Names {
			g, err := apitypes.ParseUUID(m.GUID)
			if err != nil {
				return api.ReportRowDetail{}, err
			}
			items = append(items, api.ReportMembershipName{Name: m.Name, ObjectGUID: g})
		}
		sv := api.ReportMembershipSideValueAdded
		if side == "remove" {
			sv = api.ReportMembershipSideValueRemoved
		}
		return api.ReportRowDetail{Kind: "membership", Membership: &api.ReportRowDetailMembership{Kind: "membership", RunID: apitypes.UUID(id), RowKey: rowKey,
			When: when, Object: obj, Actor: actor, Side: sv,
			AddedCount: f.Added + f.AddedOut, RemovedCount: f.Removed + f.RemovedOut, AddedOutOfScope: f.AddedOut, RemovedOutOfScope: f.RemovedOut,
			Names: api.ReportMembershipNamePage{Items: items, Page: apitypes.PageInfo{NextCursor: strp(d.Next)}}}}, nil
	}
	// created, edited, moved, renamed and a change the history cannot classify: the attributes it touched,
	// by name. Origin time and replication version are not recorded, so each is a typed unknown.
	attrs := make([]api.ReportDetailAttribute, 0, len(f.Attributes))
	for _, a := range f.Attributes {
		attrs = append(attrs, api.ReportDetailAttribute{Name: a, OriginAt: detailUnknownTime(), Version: detailUnknownInt()})
	}
	return api.ReportRowDetail{Kind: "edited", Edited: &api.ReportRowDetailEdited{Kind: "edited", RunID: apitypes.UUID(id), RowKey: rowKey,
		When: when, Object: obj, Actor: actor, Attributes: attrs, ValuesRecorded: false}}, nil
}
