package event

import (
	"sync"
	"sync/atomic"
)

// Bus is a bounded, non-blocking fan-out of Events. Publishing never waits for
// a subscriber: a consumer that cannot keep up loses events and the loss is
// counted, so a slow disk or a stuck API handler can never stall a probe.
type Bus struct {
	mu        sync.RWMutex
	subs      map[*Subscription]struct{}
	closed    bool
	published atomic.Uint64
}

// NewBus returns an empty bus.
func NewBus() *Bus {
	return &Bus{subs: make(map[*Subscription]struct{})}
}

// Subscription is a single consumer's view of the bus.
type Subscription struct {
	name      string
	ch        chan Event
	bus       *Bus
	delivered atomic.Uint64
	dropped   atomic.Uint64
	closeOnce sync.Once
}

// Name returns the subscriber name given at Subscribe.
func (s *Subscription) Name() string { return s.name }

// C is the receive side of the subscription.
func (s *Subscription) C() <-chan Event { return s.ch }

// Delivered counts events handed to this subscriber.
func (s *Subscription) Delivered() uint64 { return s.delivered.Load() }

// Dropped counts events this subscriber was too slow to accept.
func (s *Subscription) Dropped() uint64 { return s.dropped.Load() }

// Subscribe registers a consumer with a bounded buffer of capacity cap.
// Capacity is clamped to at least 1.
func (b *Bus) Subscribe(name string, capacity int) *Subscription {
	if capacity < 1 {
		capacity = 1
	}
	s := &Subscription{
		name: name,
		ch:   make(chan Event, capacity),
		bus:  b,
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		close(s.ch)
		return s
	}
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	return s
}

// Publish fans an event out to every subscriber. It never blocks. It returns
// false when the bus is closed.
func (b *Bus) Publish(e Event) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return false
	}
	b.published.Add(1)
	for s := range b.subs {
		select {
		case s.ch <- e:
			s.delivered.Add(1)
		default:
			s.dropped.Add(1)
		}
	}
	return true
}

// Published counts events accepted by the bus.
func (b *Bus) Published() uint64 { return b.published.Load() }

// Close shuts the bus down and closes every subscription channel. Events
// published afterwards are refused.
func (b *Bus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	for s := range b.subs {
		delete(b.subs, s)
		close(s.ch)
	}
	b.mu.Unlock()
}

// Close unsubscribes and closes the channel. Safe to call more than once.
func (s *Subscription) Close() {
	s.closeOnce.Do(func() {
		b := s.bus
		b.mu.Lock()
		if _, ok := b.subs[s]; ok {
			delete(b.subs, s)
			close(s.ch)
		} else if b.closed {
			// Bus.Close already closed the channel.
		} else {
			// Already unsubscribed; channel was closed at that point.
		}
		b.mu.Unlock()
	})
}
