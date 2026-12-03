package main

import (
	"context"
	"errors"
	"testing"
)

type testSandboxHTTPShutdown struct {
	shutdownErr error
	forceClosed bool
}

func (s *testSandboxHTTPShutdown) Shutdown(context.Context) error { return s.shutdownErr }
func (s *testSandboxHTTPShutdown) Close() error {
	s.forceClosed = true
	return nil
}

type testSandboxRunnerCleanup struct {
	called bool
	err    error
}

func (s *testSandboxRunnerCleanup) Close(ctx context.Context) error {
	s.called = true
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.err
}

func TestShutdownSandboxSupervisorAlwaysCleansRunners(t *testing.T) {
	shutdownErr := errors.New("shutdown failed")
	cleanupErr := errors.New("cleanup failed")
	for _, tc := range []struct {
		name       string
		shutdown   error
		cleanup    error
		forceClose bool
	}{
		{name: "graceful"},
		{name: "shutdown failure", shutdown: shutdownErr, forceClose: true},
		{name: "both fail", shutdown: shutdownErr, cleanup: cleanupErr, forceClose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &testSandboxHTTPShutdown{shutdownErr: tc.shutdown}
			resolver := &testSandboxRunnerCleanup{err: tc.cleanup}
			err := shutdownSandboxSupervisor(srv, resolver)
			if !resolver.called || srv.forceClosed != tc.forceClose ||
				(tc.shutdown != nil && !errors.Is(err, tc.shutdown)) ||
				(tc.cleanup != nil && !errors.Is(err, tc.cleanup)) ||
				(tc.shutdown == nil && tc.cleanup == nil && err != nil) {
				t.Fatalf("shutdown: err=%v cleanup=%v forced=%v", err, resolver.called, srv.forceClosed)
			}
		})
	}
}
