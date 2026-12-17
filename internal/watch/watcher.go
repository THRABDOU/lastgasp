package watch

import (
	"context"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// Watcher pushes network change events as they happen. Watch blocks until ctx
// is done (returning nil) or the underlying mechanism fails; monitors treat a
// failure as a signal to fall back to polling rather than to die.
type Watcher interface {
	Watch(ctx context.Context, emit func(event.Event)) error
}

// WatcherFunc adapts a function to Watcher.
type WatcherFunc func(ctx context.Context, emit func(event.Event)) error

// Watch calls f.
func (f WatcherFunc) Watch(ctx context.Context, emit func(event.Event)) error {
	return f(ctx, emit)
}

// eventAt is a tiny helper for watcher events, which are stamped by the kernel
// clock at the moment they are delivered.
func eventAt(iface string, layer event.Layer, kind string, data map[string]any) event.Event {
	return event.New(time.Now(), iface, layer, kind, data)
}
