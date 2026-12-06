package sync

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// readByGUIDChunk bounds the GUIDs of one search filter.
const readByGUIDChunk = 50

// readNeeded reads the objects a batch's apply could not complete (ApplyReport.NeedsRead) by objectGUID and maps
// them to observations for the ingester. One subtree search of the naming context per chunk, filtered with the
// typed Or-of-Equal filter (never a string), pinned to the DC that served the batch so the read is no older than
// the change. An object the search does not return is counted missing (deleted since: its deletion follows on
// the feed); a malformed one is counted refused and stays as the apply left it (fail-closed for a group).
func (c *incCycle) readNeeded(ctx context.Context, need []inventory.GUID, pin *connectorv1.Guid, dsa string) ([]inventory.Observation, error) {
	mp, err := NewMapper(Config{NC: c.nc})
	if err != nil {
		return nil, err
	}
	cc, pageSize, err := c.e.connect(ctx, c.tid, c.conn, c.ref, []Domain{{NC: c.nc, Kind: NCDomain}})
	if err != nil {
		return nil, err
	}
	r := &readJob{e: c.e, tid: c.tid, conn: c.conn, ref: c.ref, cc: cc, key: c.key, lease: c.lease, nc: c.nc, pageSize: pageSize,
		rep: &DomainReport{NC: c.nc}}
	if len(pin.GetValue()) != 16 {
		pin = nil
	}
	want := make(map[string]bool, len(need))
	for _, g := range need {
		want[string(g)] = true
	}
	var out []inventory.Observation
	for len(need) > 0 {
		chunk := need[:min(len(need), readByGUIDChunk)]
		need = need[len(chunk):]
		var kids []*connectorv1.Filter
		for _, g := range chunk {
			w, err := wireOf(string(g))
			if err != nil {
				return nil, err
			}
			kids = append(kids, &connectorv1.Filter{Node: &connectorv1.Filter_Equal{Equal: &connectorv1.Comparison{
				Attribute: "objectGUID", Value: &connectorv1.FilterValue{Value: &connectorv1.FilterValue_Guid{Guid: w}}}}})
		}
		spec := searchSpec{attrs: mp.Attributes(), pageSize: pageSize, pin: pin,
			filter: &connectorv1.Filter{Node: &connectorv1.Filter_Or{Or: &connectorv1.FilterList{Children: kids}}}}
		_, err := r.stream(ctx, spec, func(en *connectorv1.DirectoryEntry) error {
			id := textOf(en.GetObjectGuid().GetValue())
			if !want[id] {
				return nil // not asked for: ignored
			}
			delete(want, id)
			m, err := mp.Map(en)
			if err != nil {
				var me *Error
				if !errors.As(err, &me) {
					return err
				}
				c.rep.ReadRefused++
				return nil
			}
			o := m.Observation
			o.ObservedDSA = dsa
			if o.Kind == inventory.KindGroup && o.State == inventory.ObjLive && !hasAttr(en, "member") {
				o.MembersComplete = true // the connector omits an attribute with no values
			}
			c.rep.MembersUnresolved += m.MembersUnresolved
			out = append(out, o)
			c.rep.Read++
			return nil
		})
		if err != nil {
			return nil, r.wrap(err, "read")
		}
	}
	c.rep.ReadMissing += len(want)
	return out, nil
}
