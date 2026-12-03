package main

import (
	"context"
	"errors"
	"log"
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
func runSandboxSupervisor(addr string, cfg sandbox.Config) int {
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
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("[sandbox] 停止失败: %v", err)
			return 1
		}
		if err := resolver.Close(shutdownCtx); err != nil {
			log.Printf("[sandbox] 清理任务容器失败: %v", err)
			return 1
		}
		return 0
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[sandbox] 服务失败: %v", err)
			return 1
		}
		return 0
	}
}
