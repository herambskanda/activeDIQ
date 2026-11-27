package main

import (
	"reflect"
	"testing"
)

func TestParallelism(t *testing.T) {
	for _, c := range []struct {
		cores    int
		env      string
		want     int
		wantFail bool
	}{
		{12, "", 9, false},   // the 12-core dev box: not the old fixed 3
		{12, "0", 12, false}, // a dedicated runner
		{12, "6", 6, false},
		{2, "", 1, false}, // never below 1
		{1, "5", 1, false},
		{12, "x", 0, true},
		{12, "-1", 0, true},
	} {
		got, err := Parallelism(c.cores, c.env)
		if (err != nil) != c.wantFail || got != c.want {
			t.Errorf("Parallelism(%d,%q) = %d, %v; want %d (fail=%v)", c.cores, c.env, got, err, c.want, c.wantFail)
		}
	}
}

func TestBuildArgs(t *testing.T) {
	if got, want := buildArgs(nil, 9), []string{"test", "-count=1", "-p", "9", "-timeout", "45m", "./..."}; !reflect.DeepEqual(got, want) {
		t.Errorf("default: %v", got)
	}
	got := buildArgs([]string{"-p=2", "-run", "X", "./a"}, 9)
	if want := []string{"test", "-count=1", "-timeout", "45m", "-p=2", "-run", "X", "./a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("explicit -p must win: %v", got)
	}
}
