package replication

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

func timeOf(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	t := ts.AsTime().UTC()
	return &t
}

// timeValue reads a connector TimeValue. A zero sentinel is "never"; the max sentinel and an out-of-range FILETIME
// are not a usable instant, so they are absent rather than a made-up date.
func timeValue(v *connectorv1.TimeValue) (t *time.Time, never bool) {
	switch k := v.GetKind().(type) {
	case *connectorv1.TimeValue_At:
		return timeOf(k.At), false
	case *connectorv1.TimeValue_Sentinel:
		return nil, k.Sentinel == connectorv1.TimeSentinel_TIME_SENTINEL_ZERO
	}
	return nil, false
}
