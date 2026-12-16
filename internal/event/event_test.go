package event

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestLayerJSONRoundTrip(t *testing.T) {
	at := time.Date(2026, 12, 16, 3, 12, 7, 0, time.UTC)
	ev := New(at, "eth0", LayerInternet, KindProbeFail, map[string]any{"role": RoleInternet, "class": "timeout"})
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back Event
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Layer != LayerInternet {
		t.Errorf("layer = %v, want internet", back.Layer)
	}
	if back.Kind != KindProbeFail || back.Iface != "eth0" || back.Str("class") != "timeout" {
		t.Errorf("event changed across JSON: %+v", back)
	}
	if !back.At.Equal(at) {
		t.Errorf("timestamp changed: %v != %v", back.At, at)
	}
}

func TestUnknownLayerIsRejected(t *testing.T) {
	var l Layer
	if err := json.Unmarshal([]byte(`"bogus"`), &l); err == nil {
		t.Fatal("expected error for unknown layer")
	}
}

func TestLayerOrderIsTheLadder(t *testing.T) {
	want := []string{"link", "address", "gateway", "internet", "dns", "app"}
	got := AllLayers()
	if len(got) != len(want) {
		t.Fatalf("got %d layers, want %d", len(got), len(want))
	}
	for i, name := range want {
		if got[i].String() != name {
			t.Errorf("layer %d = %q, want %q", i, got[i], name)
		}
		if parsed, ok := ParseLayer(name); !ok || parsed != got[i] {
			t.Errorf("ParseLayer(%q) failed", name)
		}
	}
	if got[LayerApp] <= got[LayerInternet] {
		t.Error("layer ordering must walk up the ladder")
	}
}

func TestAccessorsHandleJSONNumbers(t *testing.T) {
	var back Event
	raw := `{"at":"2026-12-16T03:12:07Z","layer":"internet","kind":"probe.ok","data":{"latency_ms":12.5,"ok":true,"role":"internet","n":3}}`
	if err := json.Unmarshal([]byte(raw), &back); err != nil {
		t.Fatal(err)
	}
	if back.Float("latency_ms") != 12.5 {
		t.Errorf("float after JSON = %v, want 12.5", back.Float("latency_ms"))
	}
	if back.Float("n") != 3 {
		t.Errorf("int-valued float = %v, want 3", back.Float("n"))
	}
	if !back.Bool("ok") || !back.Has("ok") || back.Has("missing") {
		t.Error("bool/Has accessors misbehave")
	}
	local := Event{Data: map[string]any{"a": 7, "b": json.Number("2.5")}}
	if local.Float("a") != 7 || local.Float("b") != 2.5 {
		t.Error("Float must accept int and json.Number too")
	}
}

func TestBusDeliversToAllSubscribers(t *testing.T) {
	bus := NewBus()
	defer bus.Close()
	a := bus.Subscribe("a", 4)
	b := bus.Subscribe("b", 4)

	if !bus.Publish(Event{Kind: "one"}) || !bus.Publish(Event{Kind: "two"}) {
		t.Fatal("publish refused on an open bus")
	}
	for _, sub := range []*Subscription{a, b} {
		for i, want := range []string{"one", "two"} {
			select {
			case ev := <-sub.C():
				if ev.Kind != want {
					t.Errorf("%s event %d = %q, want %q", sub.Name(), i, ev.Kind, want)
				}
			default:
				t.Fatalf("%s did not receive event %d", sub.Name(), i)
			}
		}
	}
	if bus.Published() != 2 || a.Delivered() != 2 || a.Dropped() != 0 {
		t.Errorf("counters: published=%d delivered=%d dropped=%d", bus.Published(), a.Delivered(), a.Dropped())
	}
}

// A stuck consumer must never stall the publisher; it loses events and the
// loss is counted.
func TestBusNeverBlocksAndCountsDrops(t *testing.T) {
	bus := NewBus()
	slow := bus.Subscribe("slow", 2)
	fast := bus.Subscribe("fast", 16)

	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			bus.Publish(Event{Kind: "tick"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a full subscriber")
	}
	if slow.Delivered() != 2 || slow.Dropped() != 8 {
		t.Errorf("slow: delivered=%d dropped=%d, want 2 and 8", slow.Delivered(), slow.Dropped())
	}
	if fast.Delivered() != 10 || fast.Dropped() != 0 {
		t.Errorf("fast: delivered=%d dropped=%d, want 10 and 0", fast.Delivered(), fast.Dropped())
	}
}

func TestBusCloseIsSafeAndFinal(t *testing.T) {
	bus := NewBus()
	sub := bus.Subscribe("s", 2)
	manual := bus.Subscribe("m", 2)
	manual.Close()
	manual.Close() // idempotent
	if _, open := <-manual.C(); open {
		t.Error("manually closed subscription channel should be closed")
	}
	if !bus.Publish(Event{Kind: "x"}) {
		t.Fatal("publish failed with an open subscriber still registered")
	}
	select {
	case ev := <-sub.C():
		if ev.Kind != "x" {
			t.Errorf("got %q", ev.Kind)
		}
	default:
		t.Error("open subscriber missed an event")
	}
	if manual.Dropped() != 0 {
		t.Errorf("closed subscriber was counted as dropping events: %d", manual.Dropped())
	}

	bus.Close()
	bus.Close() // idempotent
	if bus.Publish(Event{Kind: "after"}) {
		t.Error("Publish succeeded on a closed bus")
	}
	if _, open := <-sub.C(); open {
		t.Error("subscription channel still open after Bus.Close")
	}
}

func TestFakeClock(t *testing.T) {
	start := time.Date(2026, 12, 16, 3, 12, 7, 0, time.UTC)
	c := NewFake(start)
	if !c.Now().Equal(start) {
		t.Fatalf("Now = %v, want %v", c.Now(), start)
	}
	c.Advance(90 * time.Second)
	if !c.Now().Equal(start.Add(90 * time.Second)) {
		t.Errorf("after Advance: %v", c.Now())
	}
	later := start.Add(2 * time.Hour)
	c.Set(later)
	if !c.Now().Equal(later) {
		t.Errorf("after Set: %v", c.Now())
	}
	if err := c.Sleep(context.Background(), time.Hour); err != nil {
		t.Errorf("fake Sleep should be immediate, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Sleep(ctx, time.Hour); err == nil {
		t.Error("fake Sleep should honour cancellation")
	}
}

func TestRealClockSleepHonoursContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := (Real{}).Sleep(ctx, time.Hour); err == nil {
		t.Fatal("Sleep should return when the context expires")
	}
	if err := (Real{}).Sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("short sleep failed: %v", err)
	}
}
