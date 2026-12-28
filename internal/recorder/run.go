package recorder

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Endpoint is a pre-bound service listener. Acquiring every listener before
// starting the recorder avoids partial startup when an address is occupied.
type Endpoint struct {
	Listener net.Listener
	Handler  http.Handler
}

// Run coordinates a foreground or supervised recorder with its local
// endpoints. A failure in any component shuts down the whole run.
func Run(parent context.Context, recorder func(context.Context) error, endpoints ...Endpoint) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, len(endpoints)+1)
	go func() { done <- recorder(ctx) }()
	servers := make([]*http.Server, 0, len(endpoints))
	for _, ep := range endpoints {
		srv := &http.Server{
			Handler: ep.Handler, ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
			IdleTimeout: 60 * time.Second,
			BaseContext: func(net.Listener) context.Context { return ctx },
		}
		servers = append(servers, srv)
		go func() {
			err := srv.Serve(ep.Listener)
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			done <- err
		}()
	}
	var errs []error
	remaining := len(endpoints) + 1
	select {
	case <-parent.Done():
	case err := <-done:
		errs = append(errs, err)
		remaining--
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	for _, srv := range servers {
		if err := srv.Shutdown(shutdown); err != nil {
			errs = append(errs, fmt.Errorf("service: shutdown: %w", err))
			_ = srv.Close()
		}
	}
	for range remaining {
		errs = append(errs, <-done)
	}
	var failures []error
	for _, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
