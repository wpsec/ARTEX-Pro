// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/config"
	"github.com/wpsec/ARTEX-local/runner"
	"github.com/wpsec/ARTEX-local/sandbox"
	"github.com/wpsec/ARTEX-local/selfupdate"
	"github.com/wpsec/ARTEX-local/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to the current project version for manual builds.
var version = "0.3.21"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr                         = flag.String("addr", ":8787", "HTTP listen address")
		dataDir                      = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy                        = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		runnerMode                   = flag.Bool("runner", false, "run the isolated Worker Runner service")
		runnerAddr                   = flag.String("runner-addr", "127.0.0.1:8790", "isolated Worker Runner listen address")
		runnerPublicKey              = flag.String("runner-public-key", "", "Runner capability public-key file")
		runnerWorkspace              = flag.String("runner-workspace", "/workspace", "isolated Worker Runner scratch root")
		runnerProxy                  = flag.String("runner-proxy", "", "egress proxy reachable from the Worker Runner")
		runnerProxyCA                = flag.String("runner-proxy-ca", "", "CA certificate path inside the Worker Runner")
		runnerSkillsDir              = flag.String("runner-skills-dir", "", "read-only skills snapshot path inside the Worker Runner")
		runnerURL                    = flag.String("runner-url", strings.TrimSpace(os.Getenv("ARTEX_RUNNER_URL")), "dedicated Worker Runner endpoint")
		runnerPublicOut              = flag.String("runner-public-key-out", strings.TrimSpace(os.Getenv("ARTEX_RUNNER_PUBLIC_KEY")), "public-key path shared read-only with Worker Runner")
		sandboxMode                  = flag.Bool("sandbox-supervisor", false, "run the disposable Worker Sandbox Supervisor")
		sandboxAddr                  = flag.String("sandbox-addr", "127.0.0.1:8791", "Sandbox Supervisor listen address")
		sandboxInstance              = flag.String("sandbox-instance", "artex-supervisor", "unique Sandbox Supervisor instance name on this Docker host")
		sandboxPublicKey             = flag.String("sandbox-public-key", "", "capability public-key file shared read-only with Sandbox Supervisor")
		sandboxImage                 = flag.String("sandbox-image", "", "digest-pinned Worker Runner image for Sandbox Supervisor")
		sandboxNetwork               = flag.String("sandbox-network", "", "egress-enforced Docker network for task sandboxes")
		sandboxProxy                 = flag.String("sandbox-egress-proxy-url", "", "egress proxy URL reachable from task sandboxes")
		sandboxProxyCA               = flag.String("sandbox-egress-proxy-ca", "", "public egress proxy CA file on the Supervisor host")
		sandboxEgressAdminURL        = flag.String("sandbox-egress-admin-url", "", "protected Sandbox egress gateway admin URL")
		sandboxEgressAdminTokenFile  = flag.String("sandbox-egress-admin-token-file", "", "Sandbox egress gateway admin token file")
		sandboxSkills                = flag.String("sandbox-skills-source", "", "read-only source skills directory copied per task sandbox")
		sandboxSkillRoot             = flag.String("sandbox-skills-snapshot-root", "", "Supervisor-owned root for per-task skills snapshots")
		sandboxCPU                   = flag.String("sandbox-cpus", "1.0", "CPU limit per task sandbox")
		sandboxMemory                = flag.String("sandbox-memory", "1g", "memory limit per task sandbox")
		sandboxPIDs                  = flag.Int("sandbox-pids", 256, "process limit per task sandbox")
		sandboxEgressMode            = flag.Bool("sandbox-egress-proxy", false, "run the Sandbox egress gateway")
		sandboxEgressAddr            = flag.String("sandbox-egress-addr", ":8792", "Sandbox egress gateway data-plane listen address")
		sandboxEgressAdminAddr       = flag.String("sandbox-egress-admin-addr", "127.0.0.1:8793", "Sandbox egress gateway admin-plane listen address")
		sandboxEgressPolicyURL       = flag.String("sandbox-egress-policy-url", "", "control-plane Sandbox egress policy endpoint")
		sandboxEgressPolicyTokenFile = flag.String("sandbox-egress-policy-token-file", "", "control-plane Sandbox egress policy token file")
		sandboxEgressProtectedCIDRs  = flag.String("sandbox-egress-protected-cidrs", "", "comma-separated protected control-plane, database, metadata CIDRs")
	)
	flag.Parse()
	modeCount := 0
	for _, enabled := range []bool{*runnerMode, *sandboxMode, *sandboxEgressMode} {
		if enabled {
			modeCount++
		}
	}
	if modeCount > 1 {
		log.Printf("[sandbox] -runner、-sandbox-supervisor 与 -sandbox-egress-proxy 不能在同一进程运行")
		return 1
	}
	if *runnerMode {
		return runWorkerRunner(*runnerAddr, *runnerPublicKey, *runnerWorkspace, *runnerProxy, *runnerProxyCA, *runnerSkillsDir)
	}
	if *sandboxMode {
		adminToken, err := readRequiredSandboxSecret(*sandboxEgressAdminTokenFile, "Sandbox egress 管理令牌")
		if err != nil {
			log.Printf("[sandbox] 启动失败: %v", err)
			return 1
		}
		return runSandboxSupervisor(*sandboxAddr, sandbox.Config{
			Instance: *sandboxInstance, Image: *sandboxImage, Network: *sandboxNetwork, PublicKeyPath: *sandboxPublicKey,
			EgressProxyURL: *sandboxProxy, EgressProxyCAPath: *sandboxProxyCA,
			EgressAdminURL: *sandboxEgressAdminURL, EgressAdminToken: adminToken,
			SkillsSourcePath: *sandboxSkills, SkillsSnapshotRoot: *sandboxSkillRoot,
			CPU: *sandboxCPU, Memory: *sandboxMemory, PIDs: *sandboxPIDs,
		})
	}
	if *sandboxEgressMode {
		adminToken, err := readRequiredSandboxSecret(*sandboxEgressAdminTokenFile, "Sandbox egress 管理令牌")
		if err != nil {
			log.Printf("[sandbox-egress] 启动失败: %v", err)
			return 1
		}
		policyToken, err := readRequiredSandboxSecret(*sandboxEgressPolicyTokenFile, "Sandbox egress 策略令牌")
		if err != nil {
			log.Printf("[sandbox-egress] 启动失败: %v", err)
			return 1
		}
		return runSandboxEgressProxy(sandbox.EgressProxyConfig{
			ListenAddr: *sandboxEgressAddr, AdminAddr: *sandboxEgressAdminAddr,
			AdminToken: adminToken, PolicyEndpoint: *sandboxEgressPolicyURL,
			PolicyToken: policyToken, ProtectedCIDRs: splitSandboxEgressCIDRs(*sandboxEgressProtectedCIDRs),
		})
	}
	policyToken, err := readOptionalSandboxSecret(*sandboxEgressPolicyTokenFile, "Sandbox egress 策略令牌")
	if err != nil {
		log.Printf("[sandbox-egress] 控制面配置失败: %v", err)
		return 1
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	zap, err := startZAPRuntime()
	if err != nil {
		log.Printf("[zap] 启动失败，ARTEX 将继续运行: %v", err)
	}
	defer func() {
		if zap != nil {
			zap.Close()
		}
	}()
	var zapReady <-chan error
	var zapDone <-chan struct{}
	if zap != nil {
		zapReady = zap.Ready()
		zapDone = zap.Done()
		select {
		case readyErr := <-zapReady:
			zapReady = nil
			if readyErr != nil {
				log.Printf("[zap] MCP listener 未就绪，ARTEX 将继续运行: %v", readyErr)
				zap.Close()
				zap = nil
				zapDone = nil
			}
		case <-ctx.Done():
			return 0
		}
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Printf("open stores: %v", err)
		return 1
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	var serverOptions server.ServerOptions
	serverOptions.SandboxEgressPolicyToken = policyToken
	if strings.TrimSpace(*runnerURL) != "" {
		publicPath := strings.TrimSpace(*runnerPublicOut)
		if publicPath == "" {
			log.Printf("[runner] 未配置 -runner-public-key-out，拒绝启用远程 Runner")
			return 1
		}
		signer, signErr := runner.LoadOrCreateSigner(filepath.Join(*dataDir, "runner", "command.ed25519"), publicPath)
		if signErr != nil {
			log.Printf("[runner] 初始化能力签名器失败: %v", signErr)
			return 1
		}
		client, clientErr := runner.NewClient(*runnerURL, signer)
		if clientErr != nil {
			log.Printf("[runner] 远程 Runner 配置无效: %v", clientErr)
			return 1
		}
		remote, remoteErr := agent.NewRemoteWorkerCommandRunner(client)
		if remoteErr != nil {
			log.Printf("[runner] 初始化远程 Worker Runner 失败: %v", remoteErr)
			return 1
		}
		serverOptions.WorkerCommandRunner = remote
		log.Printf("[runner] 已配置专用 Worker Runner: %s", *runnerURL)
	}
	srv := server.NewWithOptions(ctx, mgr, skillDir, *dataDir, config.BaseDir(), serverOptions)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)

	go func() {
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serveErr <- err
		}
	}()

	// Exit codes tell start.sh whether to stop, restart after a failure, or relaunch
	// after a staged update so Bootstrap can install the new build.
	code := 0

runLoop:
	for {
		select {
		case <-ctx.Done():
			break runLoop
		case <-zapDone:
			if ctx.Err() == nil {
				log.Printf("[zap] MCP 服务意外退出: %v，重启 ARTEX 进程以恢复 ZAP", zap.exitErr)
				code = 1
			}
			zap.Close()
			zap = nil
			zapDone = nil
			zapReady = nil
			break runLoop
		case err := <-serveErr:
			log.Printf("serve: %v", err)
			code = 1
			shutdown(agent.AbortShutdown)
			break runLoop
		case readyErr := <-zapReady:
			if readyErr != nil {
				log.Printf("[zap] MCP listener 未就绪，ARTEX 将继续运行: %v", readyErr)
				zap.Close()
				zap = nil
				zapDone = nil
			}
			zapReady = nil
		case <-server.RestartRequested():
			code = selfupdate.ExitRestart
			shutdown(agent.AbortShutdown)
			break runLoop
		}
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
