package migration

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type bufWriter struct {
	bytes.Buffer
	committed, aborted bool
}

func (b *bufWriter) Commit() error { b.committed = true; return nil }
func (b *bufWriter) Abort() error  { b.aborted = true; return nil }

const testJob = "11111111-2222-4333-8444-555555555555"

func testTenant(t *testing.T) tenant.ID {
	t.Helper()
	id, err := tenant.Parse("0b8a1c52-6f0e-4f3a-9d57-3a0f6b1c2d4e")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func freshKey(t *testing.T) (raw []byte, mk func() keys.DEK) {
	t.Helper()
	raw = make([]byte, keys.DEKSize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return raw, func() keys.DEK {
		d, err := keys.DEKFromBytes(1, append([]byte(nil), raw...))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
}

func sealAll(t *testing.T, tid tenant.ID, mk func() keys.DEK, plain []byte, chunks int) []byte {
	t.Helper()
	inner := &bufWriter{}
	w := newSealWriter(inner, &jobKey{dek: mk(), version: 1}, tid, testJob)
	step := max(1, len(plain)/chunks)
	for off := 0; off < len(plain); off += step {
		if _, err := w.Write(plain[off:min(off+step, len(plain))]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Commit(); err != nil || !inner.committed {
		t.Fatalf("commit: %v committed=%v", err, inner.committed)
	}
	return inner.Bytes()
}

func unsealAll(tid tenant.ID, mk func() keys.DEK, ct []byte) ([]byte, error) {
	return io.ReadAll(&unsealReader{src: bytes.NewReader(ct), dek: mk(), tid: tid, jobID: testJob})
}

func TestQuarantineFraming(t *testing.T) {
	tid := testTenant(t)
	_, mk := freshKey(t)
	for _, n := range []int{0, 1, frameSize - 1, frameSize, frameSize + 1, 3*frameSize + 17, 4 * frameSize} {
		plain := make([]byte, n)
		_, _ = rand.Read(plain)
		ct := sealAll(t, tid, mk, plain, 7)
		if n > 64 && bytes.Contains(ct, plain[:64]) {
			t.Fatalf("n=%d: the ciphertext holds the plaintext", n)
		}
		got, err := unsealAll(tid, mk, ct)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("n=%d: round trip err=%v equal=%v", n, err, bytes.Equal(got, plain))
		}
	}
}

// quarantine_key_destroyed_at_job_end, the cryptographic half: a copy of the ciphertext opens only with the
// job key, and the key exists nowhere else once destroyed. (The service half is in upload_pg_test.go.)
func TestQuarantineNeedsTheJobKey(t *testing.T) {
	tid := testTenant(t)
	_, mk := freshKey(t)
	_, other := freshKey(t)
	plain := bytes.Repeat([]byte("CANARY-secret,"), 20000)
	ct := sealAll(t, tid, mk, plain, 3)
	if _, err := unsealAll(tid, other, ct); !errors.Is(err, ErrQuarantineFormat) {
		t.Fatalf("another key: err = %v", err)
	}
	d := mk()
	d.Destroy()
	if _, err := io.ReadAll(&unsealReader{src: bytes.NewReader(ct), dek: d, tid: tid, jobID: testJob}); err == nil {
		t.Fatal("a destroyed key opened the object")
	}
	// The same bytes under another tenant or another job are not readable either.
	other2, _ := tenant.Parse("1c9b2d63-7a1f-4a4b-8e68-4b1a7c2d3e5f")
	if _, err := unsealAll(other2, mk, ct); !errors.Is(err, ErrQuarantineFormat) {
		t.Fatalf("another tenant: err = %v", err)
	}
	if _, err := io.ReadAll(&unsealReader{src: bytes.NewReader(ct), dek: mk(), tid: tid, jobID: "99999999-2222-4333-8444-555555555555"}); !errors.Is(err, ErrQuarantineFormat) {
		t.Fatalf("another job: err = %v", err)
	}
}

func TestQuarantineDamageIsDetected(t *testing.T) {
	tid := testTenant(t)
	_, mk := freshKey(t)
	plain := make([]byte, 3*frameSize+5)
	ct := sealAll(t, tid, mk, plain, 5)
	// Frames are [flag][len][blob]; find their boundaries.
	var cut []int
	for off := 0; off < len(ct); {
		cut = append(cut, off)
		off += 5 + int(uint32(ct[off+1])<<24|uint32(ct[off+2])<<16|uint32(ct[off+3])<<8|uint32(ct[off+4]))
	}
	if len(cut) != 4 {
		t.Fatalf("frames = %d, want 4", len(cut))
	}
	frame := func(i int) []byte {
		end := len(ct)
		if i+1 < len(cut) {
			end = cut[i+1]
		}
		return ct[cut[i]:end]
	}
	cases := map[string][]byte{
		"truncated_before_final": ct[:cut[3]],
		"truncated_mid_frame":    ct[:len(ct)-3],
		"first_frame_dropped":    ct[cut[1]:],
		"frames_swapped":         bytes.Join([][]byte{frame(1), frame(0), frame(2), frame(3)}, nil),
		"final_flag_cleared":     append(append([]byte(nil), ct[:cut[3]]...), append([]byte{0}, ct[cut[3]+1:]...)...),
		"bit_flipped":            append(append([]byte(nil), ct[:100]...), append([]byte{ct[100] ^ 1}, ct[101:]...)...),
		"oversized_length":       append([]byte{0, 0xff, 0xff, 0xff, 0xff}, ct[5:]...),
		"bytes_after_final":      append(append([]byte(nil), ct...), 0),
		"second_object_appended": append(append([]byte(nil), ct...), ct...),
	}
	for name, bad := range cases {
		if got, err := unsealAll(tid, mk, bad); !errors.Is(err, ErrQuarantineFormat) {
			t.Errorf("%s: err = %v (read %d bytes), want ErrQuarantineFormat", name, err, len(got))
		}
	}
}

// TestActionInputsCarryNoKeyMaterial: the wrapped job key must never be a field of an Action input or
// payload, because the operation kernel may persist both (operations.input, operation_steps.plan). It walks
// every type reachable from them.
func TestActionInputsCarryNoKeyMaterial(t *testing.T) {
	bad := regexp.MustCompile(`(?i)key|wrapped|secret`)
	seen := map[reflect.Type]bool{}
	var walk func(path string, ty reflect.Type)
	walk = func(path string, ty reflect.Type) {
		for ty.Kind() == reflect.Pointer || ty.Kind() == reflect.Slice || ty.Kind() == reflect.Array || ty.Kind() == reflect.Map {
			if ty.Kind() == reflect.Slice && ty.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s is a byte slice: key material could ride in it", path)
				return
			}
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct || seen[ty] {
			return
		}
		seen[ty] = true
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			if bad.MatchString(f.Name) {
				t.Errorf("%s.%s: the name suggests key material", path, f.Name)
			}
			walk(path+"."+f.Name, f.Type)
		}
	}
	for name, v := range map[string]any{
		"SubmitJobInput": SubmitJobInput{}, "AbortJobInput": AbortJobInput{}, "jobPayload": jobPayload{}, "abortPayload": abortPayload{},
	} {
		walk(name, reflect.TypeOf(v))
	}
}

func TestSealWriterAbortDiscardsAndDestroysTheKey(t *testing.T) {
	tid := testTenant(t)
	_, mk := freshKey(t)
	inner := &bufWriter{}
	d := mk()
	w := newSealWriter(inner, &jobKey{dek: d}, tid, testJob)
	_, _ = w.Write([]byte("x"))
	if err := w.Abort(); err != nil || !inner.aborted || inner.committed {
		t.Fatalf("abort: %v %+v", err, inner)
	}
}

func TestValidateTTL(t *testing.T) {
	for _, c := range []struct {
		ttl  string
		want error
	}{{"0", nil}, {"60s", nil}, {"24h", nil}, {"24h0m1s", ErrTTLAboveDefault}, {"48h", ErrTTLAboveDefault}, {"500ms", ErrInvalid}} {
		d := parseDur(t, c.ttl)
		err := (&Service{QuarantineTTL: d}).Validate()
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("ttl %s: err = %v, want %v", c.ttl, err, c.want)
		}
	}
}

func parseDur(t *testing.T, s string) time.Duration {
	t.Helper()
	if s == "0" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
