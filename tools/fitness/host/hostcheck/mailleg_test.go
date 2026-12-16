package hostcheck

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestSinkImage(t *testing.T) {
	compose, err := os.ReadFile("../../../../lab/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sinkImage(compose); err != nil {
		t.Fatal(err)
	}
	if _, err := sinkImage([]byte("image: axllent/mailpit:v1.35.0\n")); err == nil {
		t.Fatal("an unpinned sink image was accepted")
	}
}

func TestHeldMessagesCountsWhatTheSinkHolds(t *testing.T) {
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"messages":[{},{}]}`)
	}))
	defer sink.Close()
	if n, err := heldMessages(sink.URL, "to:owner@lab.test"); err != nil || n != 2 {
		t.Fatalf("heldMessages = %d, %v, want 2", n, err)
	}
}
