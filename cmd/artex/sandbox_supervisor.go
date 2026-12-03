package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wpsec/ARTEX-local/sandbox"
)

// runSandboxSupervisor owns only disposable Runner lifecycle and the narrow
// Runner protocol gateway. It must be deployed separately from the control
// plane; only this process may receive Docker access.
func runSandboxSupervisor(addr string, cfg sandbox.Config, tlsConfig *tls.Config) int {
	resolver, err := sandbox.NewDockerSupervisor(cfg)
	if err != nil {
		log.Printf("[sandbox] 启动失败: %v", err)
		return 1
	}
	handler, err := sandbox.NewServer(cfg.PublicKeyPath, resolver)
	if err != nil {
		log.Printf("[sandbox] 初始化网关失败: %v", err)
		return 1
	}
	if err := resolver.Reconcile(context.Background()); err != nil {
		log.Printf("[sandbox] 回收遗留任务容器失败: %v", err)
		return 1
	}
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("[sandbox] 监听失败: %v", err)
		return 1
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	retryDone := make(chan struct{})
	go func() {
		defer close(retryDone)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sigCtx.Done():
				return
			case <-ticker.C:
				scanCtx, cancelScan := context.WithTimeout(sigCtx, 5*time.Second)
				err := resolver.DiscoverOrphanedRunners(scanCtx)
				cancelScan()
				if err != nil && sigCtx.Err() == nil {
					log.Printf("[sandbox] 检查遗留任务容器失败: %v", err)
				}
				if err := resolver.RetryPendingCleanup(sigCtx); err != nil && sigCtx.Err() == nil {
					log.Printf("[sandbox] 重试任务容器清理失败: %v", err)
				}
			}
		}
	}()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(listener) }()
	var serveErr error
	select {
	case <-sigCtx.Done():
	case serveErr = <-errCh:
	}
	stop()
	<-retryDone
	cleanupErr := shutdownSandboxSupervisor(srv, resolver)
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Printf("[sandbox] 服务失败: %v", serveErr)
	}
	if cleanupErr != nil {
		log.Printf("[sandbox] 停止或清理失败: %v", cleanupErr)
	}
	if cleanupErr != nil || (serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed)) {
		return 1
	}
	return 0
}

type sandboxHTTPShutdown interface {
	Shutdown(context.Context) error
	Close() error
}

type sandboxRunnerCleanup interface {
	Close(context.Context) error
}

func shutdownSandboxSupervisor(srv sandboxHTTPShutdown, resolver sandboxRunnerCleanup) error {
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	shutdownErr := srv.Shutdown(shutdownCtx)
	cancelShutdown()
	if shutdownErr != nil {
		shutdownErr = errors.Join(shutdownErr, srv.Close())
	}
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelCleanup()
	return errors.Join(shutdownErr, resolver.Close(cleanupCtx))
}
