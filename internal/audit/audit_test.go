package audit

import (
	"context"
	"testing"
	"time"

	"github.com/nomad-andy/nomad-andy/internal/db"
)

func TestListFiltersByCapabilities(t *testing.T) {
	d, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	l := New(d, 1000)

	for _, c := range []string{"read-job", "read-logs", "submit-job", "any", ""} {
		l.Log(Entry{Kind: "proxy", Method: "GET", Path: "/v1/x", Capability: c, Decision: "allow", Time: time.Now()})
	}
	l.Close() // flushes

	got := func(caps ...string) map[string]int {
		es, err := l.List(context.Background(), Query{Capabilities: caps})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]int{}
		for _, e := range es {
			m[e.Capability]++
		}
		return m
	}

	if n := len(got()); n != 5 {
		t.Fatalf("no filter: want 5 distinct capabilities, got %d", n)
	}
	if m := got("read-job"); len(m) != 1 || m["read-job"] != 1 {
		t.Fatalf("single: %v", m)
	}
	if m := got("read-job", "submit-job"); len(m) != 2 || m["read-job"] != 1 || m["submit-job"] != 1 {
		t.Fatalf("multiple: %v", m)
	}
	if m := got(OtherCapability); len(m) != 2 || m["any"] != 1 || m[""] != 1 {
		t.Fatalf("other: %v", m)
	}
	if m := got("read-logs", OtherCapability); len(m) != 3 || m["read-logs"] != 1 || m["any"] != 1 || m[""] != 1 {
		t.Fatalf("mixed: %v", m)
	}
}
