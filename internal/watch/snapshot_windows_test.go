package watch

import (
	"context"
	"testing"
)

func TestWindowsSnapshot(t *testing.T) {
	s, err := SnapshotNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Interfaces) == 0 {
		t.Fatal("no network interfaces")
	}
	if s.DefaultRoute.Iface != "" && s.Active(s.DefaultRoute.Iface) == nil {
		t.Fatal("route references an unknown adapter")
	}
	if _, ok := bootDuration(); !ok {
		t.Fatal("missing uptime")
	}
}
