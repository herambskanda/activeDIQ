package step_test

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/personal"
)

// step cannot import personal (personal imports step), so SubjectOfObject carries the dir: format
// itself; this pins that it equals personal.DirSubject for accepted and refused input alike.
func TestSubjectOfObjectAgreesWithPersonalDirSubject(t *testing.T) {
	const c, g = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8", "11111111-2222-4333-8444-555555555555"
	for _, in := range [][2]string{{c, g}, {"", g}, {c, ""}, {"x", g}, {c, "x"}, {c + ":x", g}, {"0B1C2D3E-4F50-4A61-8B72-93A4B5C6D7E8", g}} {
		want, wok := personal.DirSubject(in[0], in[1])
		got, err := step.SubjectOfObject(in[0], in[1])
		if wok != (err == nil) || (wok && got.String() != want) {
			t.Errorf("%q: personal=(%q,%v) step=(%q,%v)", in, want, wok, got, err)
		}
	}
}
