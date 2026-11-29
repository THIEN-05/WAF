//go:build integration

package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/example/wafplatform/controlplane/internal/api"
	"github.com/example/wafplatform/controlplane/internal/platform/config"
	"github.com/example/wafplatform/controlplane/internal/platform/db"
	"github.com/example/wafplatform/controlplane/internal/tenant"
	"github.com/google/uuid"
)

func TestAPIKeyUsesPlanRequestLimitIntegration(t *testing.T) {
	ctx, admin, app, redisClient, cleanup := siteIntegrationBase(t)
	userID, tenantID := registerSiteIntegrationUser(t, ctx, admin, app, redisClient, cleanup, "api-rate")
	planID, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	cleanup.plan(planID)
	planCode := "integration-api-rate-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	entitlements := `{"version":1,"limits":{"sites":-1,"api_requests_per_minute":2},"features":{"api_access":true}}`
	if _, err = admin.Exec(ctx, `INSERT INTO public.plans(id,code,entitlements) VALUES($1,$2,$3::jsonb)`, planID, planCode, entitlements); err != nil {
		t.Fatalf("create isolated plan fixture: %v", err)
	}
	if _, err = admin.Exec(ctx, `UPDATE public.subscriptions SET plan_id=$2 WHERE tenant_id=$1 AND status='active'`, tenantID, planID); err != nil {
		t.Fatalf("assign isolated plan fixture: %v", err)
	}
	key, err := (tenant.Service{Pool: app}).CreateAPIKey(ctx, tenantID, userID, "integration rate test", []string{"sites:read"}, nil)
	if err != nil {
		t.Fatalf("create API key: %v", err)
	}
	t.Cleanup(func() {
		keys, keyErr := redisClient.Keys(ctx, "cp:api:key-rate:"+key.ID.String()+":*").Result()
		if keyErr != nil {
			t.Errorf("find API-key rate fixture: %v", keyErr)
			return
		}
		if len(keys) > 0 {
			if keyErr = redisClient.Del(ctx, keys...).Err(); keyErr != nil {
				t.Errorf("remove API-key rate fixture: %v", keyErr)
			}
		}
	})
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := api.New(config.Config{
		JWTPrivateKey: base64.RawStdEncoding.EncodeToString(privateKey),
		TOTPKey:       base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
	}, &db.Pool{Pool: app}, redisClient, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("construct API server: %v", err)
	}
	router := server.Router()
	remoteIP := net.IPv4(203, tenantID[0], tenantID[1], tenantID[2]).String()
	request := func() *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/tenants/"+tenantID.String()+"/sites", nil)
		req.RemoteAddr = net.JoinHostPort(remoteIP, "12345")
		req.Header.Set("Authorization", "Bearer "+key.Plaintext)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	for i := 1; i <= 2; i++ {
		response := request()
		if response.Code != http.StatusOK {
			t.Fatalf("request %d status=%d body=%s, want 200", i, response.Code, response.Body.String())
		}
	}
	limited := request()
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") == "" {
		t.Fatalf("request over plan limit status=%d retry-after=%q body=%s, want 429 and Retry-After", limited.Code, limited.Header().Get("Retry-After"), limited.Body.String())
	}
}
