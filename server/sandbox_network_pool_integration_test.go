package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/sandbox"
)

func openSandboxIntegrationDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL test DSN is not configured")
	}
	u, err := url.Parse(dsn)
	name := strings.TrimPrefix(u.Path, "/")
	loopback := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"
	if err != nil || !loopback || !strings.Contains(name, "test") {
		t.Fatal("sandbox integration requires the dedicated loopback test database")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func TestSandboxNetworkPoolPolicyPostgresIntegration(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	allowed, err := pg.CreateTask("fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	conflicting, err := pg.CreateTask("fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := pg.Assets()
	if _, err := assets.AddAgentScope(conflicting.ID, "cidr", "10.128.0.0/24", "fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, assets: assets}, sandboxEgressPolicyToken: "fixture-policy"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /network-pool", s.authorizeSandboxNetworkPool)
	policyServer := httptest.NewServer(mux)
	defer policyServer.Close()
	proxy, err := sandbox.NewEgressProxy(sandbox.EgressProxyConfig{
		ListenAddr: "127.0.0.1:8792", AdminAddr: "127.0.0.1:8793", UpstreamAddr: "127.0.0.1:8795",
		AdminToken: "fixture-admin", PolicyEndpoint: policyServer.URL, PolicyToken: "fixture-policy",
		TrafficProxyURL: "http://127.0.0.1:1", ProtectedCIDRs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	adminServer := httptest.NewServer(proxy.AdminHandler())
	defer adminServer.Close()
	client, err := sandbox.NewEgressAdminClient(adminServer.URL, "fixture-admin", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), allowed.ID, "10.128.0.0/16"); err != nil {
		t.Fatalf("non-overlapping task: %v", err)
	}
	if err := client.AuthorizeNetworkPool(context.Background(), conflicting.ID, "10.128.0.0/16"); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlapping task was not rejected: %v", err)
	}
}
