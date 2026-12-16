package hostcheck

import (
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
