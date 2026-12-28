package recorder

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
)

func TestRunStopsOnRecorderFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("recorder stopped")
	err = Run(context.Background(), func(context.Context) error { return failure }, Endpoint{Listener: ln, Handler: http.NotFoundHandler()})
	if !errors.Is(err, failure) {
		t.Fatalf("lost error: %v", err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("listener left open")
	}
}

func TestRunStopsRecorderOnListenerFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	err = Run(context.Background(), func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}, Endpoint{Listener: ln, Handler: http.NotFoundHandler()})
	if err == nil {
		t.Fatal("listener failure was swallowed")
	}
}
