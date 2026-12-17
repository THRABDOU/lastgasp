package watch

import (
	"reflect"
	"testing"
)

func TestClassifyAddrs(t *testing.T) {
	ifc := Iface{Addrs: []string{
		"192.168.1.42/24",
		"169.254.10.42/16",
		"fe80::c0de/64",
		"2001:db8::1/64",
		"10.0.0.5", // bare address, tolerated for fixtures
		"garbage",
		"127.0.0.1/8",
		"ff02::1/128",
	}}
	usable, linkLocal := ClassifyAddrs(ifc)
	wantUsable := []string{"192.168.1.42/24", "2001:db8::1/64", "10.0.0.5"}
	wantLinkLocal := []string{"169.254.10.42/16", "fe80::c0de/64"}
	if !reflect.DeepEqual(usable, wantUsable) {
		t.Errorf("usable = %v, want %v", usable, wantUsable)
	}
	if !reflect.DeepEqual(linkLocal, wantLinkLocal) {
		t.Errorf("linkLocal = %v, want %v", linkLocal, wantLinkLocal)
	}
}

func TestActiveInterfacePreference(t *testing.T) {
	s := Snapshot{
		Interfaces: []Iface{
			{Name: "lo", Up: true, Carrier: true, Loopback: true, Addrs: []string{"127.0.0.1/8"}},
			{Name: "eth0", Up: true, Carrier: false},
			{Name: "wlan0", Up: true, Carrier: true, Addrs: []string{"192.168.1.42/24"}},
		},
		DefaultRoute: DefaultRoute{Iface: "eth0", Gateway: "192.168.1.1"},
	}

	if got := s.Active(""); got == nil || got.Name != "eth0" {
		t.Errorf("default-route interface not preferred: %+v", got)
	}
	if got := s.Active("wlan0"); got == nil || got.Name != "wlan0" {
		t.Errorf("explicit override not honoured: %+v", got)
	}
	if got := s.Active("nope"); got != nil {
		t.Errorf("unknown override returned %+v, want nil", got)
	}

	// Without a default route, the first up non-loopback interface that has
	// something to work with (an address or a carrier) wins: eth0 is up but
	// dead, so wlan0 is the right fallback.
	s.DefaultRoute = DefaultRoute{}
	if got := s.Active(""); got == nil || got.Name != "wlan0" {
		t.Errorf("fallback should skip eth0 (no carrier, no address) and pick wlan0: %+v", got)
	}

	// A down interface that still has an address is named, so the verdict can
	// say "lgc0 is down" instead of "no usable network interface".
	down := Snapshot{Interfaces: []Iface{{Name: "lgc0", Up: false, Carrier: false, Addrs: []string{"192.168.1.42/24"}}}}
	if got := down.Active(""); got == nil || got.Name != "lgc0" {
		t.Errorf("down interface with an address should be named: %+v", got)
	}

	// Only loopback left: nothing to test.
	empty := Snapshot{Interfaces: []Iface{{Name: "lo", Up: true, Carrier: true, Loopback: true}}}
	if got := empty.Active(""); got != nil {
		t.Errorf("loopback must never be chosen: %+v", got)
	}
}

func TestGatewayParsing(t *testing.T) {
	s := Snapshot{DefaultRoute: DefaultRoute{Gateway: "192.168.1.1"}}
	if got := s.Gateway(); !got.IsValid() || got.String() != "192.168.1.1" {
		t.Errorf("gateway = %v", got)
	}
	for _, bad := range []string{"", "0.0.0.0", "not-an-ip"} {
		s := Snapshot{DefaultRoute: DefaultRoute{Gateway: bad}}
		if got := s.Gateway(); got.IsValid() {
			t.Errorf("gateway %q parsed as valid %v", bad, got)
		}
	}
}
