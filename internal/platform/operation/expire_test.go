package operation

import (
	"errors"
	"testing"
)

func TestExpireReasonSet(t *testing.T) {
	want := map[ExpireReason]ExpireActor{
		ExpireExpired: ExpireActorSystem, ExpireSLA: ExpireActorSystem, ExpireWithdrawnByAdmin: ExpireActorHuman,
		ExpireSourceChanged: ExpireActorSystem, ExpireSourceClosed: ExpireActorSystem, ExpireFeatureDisabled: ExpireActorSystem,
	}
	if len(ExpireReasons()) != 6 || len(want) != 6 {
		t.Fatalf("reasons = %d, want six", len(ExpireReasons()))
	}
	for _, r := range ExpireReasons() {
		if a, ok := r.Actor(); !ok || a != want[r] {
			t.Errorf("%s: actor %q ok=%v, want %q", r, a, ok, want[r])
		}
	}
	if _, ok := ExpireReason("rejected").Actor(); ok {
		t.Error("an unknown reason has an actor")
	}
}

func TestExpireRequestSystemRules(t *testing.T) {
	ok := ExpireFacts{RequestRef: "wr-1", AwaitingApproval: true, Origin: "itsm", ExternalConnection: "c1"}
	tests := []struct {
		name  string
		call  ExpireCall
		facts func(ExpireFacts) ExpireFacts
		want  error
	}{
		{"expired", ExpireCall{Reason: ExpireExpired, RequestRef: "wr-1"}, nil, nil},
		{"feature_disabled", ExpireCall{Reason: ExpireFeatureDisabled, RequestRef: "wr-1"}, nil, nil},
		{"unknown reason", ExpireCall{Reason: "bogus", RequestRef: "wr-1"}, nil, ErrExpireReason},
		{"ref mismatch", ExpireCall{Reason: ExpireSLA, RequestRef: "wr-2"}, nil, ErrExpireRef},
		{"empty call ref", ExpireCall{Reason: ExpireSLA}, nil, ErrExpireRef},
		{"operation with no request_ref", ExpireCall{Reason: ExpireSLA, RequestRef: "wr-1"},
			func(f ExpireFacts) ExpireFacts { f.RequestRef = ""; return f }, ErrExpireRef},
		{"not awaiting", ExpireCall{Reason: ExpireExpired, RequestRef: "wr-1"},
			func(f ExpireFacts) ExpireFacts { f.AwaitingApproval = false; return f }, ErrExpireNotAwait},
		{"source_changed ok", ExpireCall{Reason: ExpireSourceChanged, RequestRef: "wr-1", Connection: "c1"}, nil, nil},
		{"source_closed foreign connection", ExpireCall{Reason: ExpireSourceClosed, RequestRef: "wr-1", Connection: "c2"}, nil, ErrExpireSource},
		{"source no connection", ExpireCall{Reason: ExpireSourceClosed, RequestRef: "wr-1"}, nil, ErrExpireSource},
		{"source not itsm origin", ExpireCall{Reason: ExpireSourceChanged, RequestRef: "wr-1", Connection: "c1"},
			func(f ExpireFacts) ExpireFacts { f.Origin = OriginConsole; return f }, ErrExpireSource},
		{"source queued", ExpireCall{Reason: ExpireSourceChanged, RequestRef: "wr-1", Connection: "c1"},
			func(f ExpireFacts) ExpireFacts { f.Queued = true; return f }, ErrExpireSource},
		{"withdrawn_by_admin human", ExpireCall{Reason: ExpireWithdrawnByAdmin, RequestRef: "wr-1"}, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := ok
			if tc.facts != nil {
				f = tc.facts(f)
			}
			a, err := checkExpire(tc.call, f)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil {
				if wa, _ := tc.call.Reason.Actor(); a != wa {
					t.Fatalf("actor %q, want %q", a, wa)
				}
			}
		})
	}
}
