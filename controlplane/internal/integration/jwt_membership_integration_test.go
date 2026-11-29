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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/api"
	"github.com/example/wafplatform/controlplane/internal/auth"
	"github.com/example/wafplatform/controlplane/internal/entitlement"
	"github.com/example/wafplatform/controlplane/internal/platform/config"
	"github.com/example/wafplatform/controlplane/internal/platform/db"
	"github.com/example/wafplatform/controlplane/internal/site"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

func TestJWTClaimsRequireCurrentTenantMembershipIntegration(t *testing.T) {
	ctx, admin, app, redisClient, cleanup := siteIntegrationBase(t)
	userA, tenantA := registerSiteIntegrationUser(t, ctx, admin, app, redisClient, cleanup, "jwt-tenant-a")
	userB, tenantB := registerSiteIntegrationUser(t, ctx, admin, app, redisClient, cleanup, "jwt-tenant-b")
	const secretSiteName = "tenant-b-private-site-name"
	siteB, err := (site.Service{Pool: app, Quota: entitlement.Service{Pool: app}}).Create(ctx, tenantB, userB, secretSiteName)
	if err != nil {
		t.Fatalf("create tenant B site fixture: %v", err)
	}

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

	makeToken := func(subject, tenantID uuid.UUID, role, kid string) string {
		t.Helper()
		claims := jwt.MapClaims{
			"sub": subject.String(), "tenant_id": tenantID.String(), "role": role,
			"iss": auth.AccessTokenIssuer, "aud": auth.AccessTokenAudience,
			"iat": time.Now().Add(-time.Second).Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		}
		token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		if kid != "" {
			token.Header["kid"] = kid
		}
		encoded, signErr := token.SignedString(privateKey)
		if signErr != nil {
			t.Fatalf("sign test token: %v", signErr)
		}
		return encoded
	}
	remoteIP := net.IPv4(198, userA[0], userA[1], userA[2]).String()
	requestBody := func(method, token, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = net.JoinHostPort(remoteIP, "12345")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	requestMethod := func(method, token, path string) *httptest.ResponseRecorder {
		return requestBody(method, token, path, `{}`)
	}
	request := func(token, path string) *httptest.ResponseRecorder {
		return requestMethod(http.MethodGet, token, path)
	}
	assertNoTenantBData := func(response *httptest.ResponseRecorder) {
		t.Helper()
		if strings.Contains(response.Body.String(), secretSiteName) {
			t.Fatalf("response leaked tenant B data: %s", response.Body.String())
		}
	}
	pathA := "/v1/tenants/" + tenantA.String() + "/sites"
	pathB := "/v1/tenants/" + tenantB.String() + "/sites"
	validA := makeToken(userA, tenantA, "owner", "cp-1")

	t.Run("valid membership is accepted", func(t *testing.T) {
		response := request(validA, pathA)
		if response.Code != http.StatusOK {
			t.Fatalf("valid token status=%d body=%s, want 200", response.Code, response.Body.String())
		}
		assertNoTenantBData(response)
	})

	t.Run("signed tenant claim for another tenant is rejected", func(t *testing.T) {
		response := request(makeToken(userA, tenantB, "owner", "cp-1"), pathB)
		if response.Code != http.StatusUnauthorized && response.Code != http.StatusNotFound {
			t.Fatalf("mismatched tenant claim status=%d body=%s, want 401 or 404", response.Code, response.Body.String())
		}
		assertNoTenantBData(response)
	})

	t.Run("signed subject without membership is rejected", func(t *testing.T) {
		response := request(makeToken(userB, tenantA, "owner", "cp-1"), pathA)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("mismatched subject status=%d body=%s, want 401", response.Code, response.Body.String())
		}
		assertNoTenantBData(response)
	})

	t.Run("missing and unknown key IDs are rejected", func(t *testing.T) {
		for _, tc := range []struct{ name, kid string }{{name: "missing"}, {name: "unknown", kid: "retired-kid"}} {
			t.Run(tc.name, func(t *testing.T) {
				response := request(makeToken(userA, tenantA, "owner", tc.kid), pathA)
				if response.Code != http.StatusUnauthorized {
					t.Fatalf("kid %q status=%d body=%s, want 401", tc.kid, response.Code, response.Body.String())
				}
			})
		}
	})

	t.Run("database role change invalidates old owner token", func(t *testing.T) {
		if _, err := admin.Exec(ctx, `UPDATE public.memberships SET role='viewer' WHERE tenant_id=$1 AND user_id=$2`, tenantA, userA); err != nil {
			t.Fatalf("demote tenant A membership: %v", err)
		}
		response := request(validA, pathA)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("stale owner token status=%d body=%s, want 401", response.Code, response.Body.String())
		}
		if _, err := admin.Exec(ctx, `UPDATE public.memberships SET role='owner' WHERE tenant_id=$1 AND user_id=$2`, tenantA, userA); err != nil {
			t.Fatalf("restore tenant A membership: %v", err)
		}
	})

	t.Run("tenant B path ID is hidden from tenant A", func(t *testing.T) {
		response := request(validA, pathB)
		if response.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant path status=%d body=%s, want 404", response.Code, response.Body.String())
		}
		assertNoTenantBData(response)
	})

	t.Run("every OpenAPI tenant route hides tenant B", func(t *testing.T) {
		spec, err := os.ReadFile("../../openapi/v1.yaml")
		if err != nil {
			t.Fatalf("read OpenAPI route inventory: %v", err)
		}
		var document struct {
			Paths map[string]map[string]yaml.Node `yaml:"paths"`
		}
		if err = yaml.Unmarshal(spec, &document); err != nil {
			t.Fatalf("parse OpenAPI route inventory: %v", err)
		}
		checked := 0
		for path, operations := range document.Paths {
			if !strings.Contains(path, "{tenant_id}") {
				continue
			}
			for method := range operations {
				switch strings.ToUpper(method) {
				case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
				default:
					continue
				}
				concretePath := strings.ReplaceAll(path, "{tenant_id}", tenantB.String())
				for strings.Contains(concretePath, "{") {
					start := strings.IndexByte(concretePath, '{')
					end := strings.IndexByte(concretePath[start:], '}')
					if end < 0 {
						t.Fatalf("malformed OpenAPI path template %q", path)
					}
					end += start
					concretePath = concretePath[:start] + uuid.NewString() + concretePath[end+1:]
				}
				response := requestMethod(strings.ToUpper(method), validA, concretePath)
				if response.Code != http.StatusNotFound {
					t.Errorf("cross-tenant OpenAPI operation %s %s returned %d, want 404: %s", strings.ToUpper(method), path, response.Code, response.Body.String())
				}
				assertNoTenantBData(response)
				checked++
			}
		}
		if checked == 0 {
			t.Fatal("OpenAPI route walk found no operations with tenant_id")
		}
	})

	t.Run("foreign resource IDs return 404 inside tenant A routes", func(t *testing.T) {
		memberPath := "/v1/tenants/" + tenantA.String() + "/members/" + userB.String()
		keyPath := "/v1/tenants/" + tenantA.String() + "/api-keys/" + uuid.NewString()
		foreignSitePath := "/v1/tenants/" + tenantA.String() + "/sites/" + siteB.ID.String()
		cases := []struct {
			name, method, path, body string
		}{
			{name: "remove foreign member", method: http.MethodDelete, path: memberPath, body: `{}`},
			{name: "revoke foreign API key", method: http.MethodDelete, path: keyPath, body: `{}`},
			{name: "add domain to foreign site", method: http.MethodPost, path: foreignSitePath + "/domains", body: `{"hostname":"` + testHostname("foreign") + `"}`},
			{name: "add origin to foreign site", method: http.MethodPost, path: foreignSitePath + "/origins", body: `{"url":"https://example.com"}`},
			{name: "analytics for foreign site", method: http.MethodGet, path: "/v1/sites/" + siteB.ID.String() + "/analytics/overview", body: `{}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				response := requestBody(tc.method, validA, tc.path, tc.body)
				if response.Code != http.StatusNotFound {
					t.Fatalf("%s returned %d, want 404: %s", tc.name, response.Code, response.Body.String())
				}
				assertNoTenantBData(response)
			})
		}

		var emailB string
		if err := admin.QueryRow(ctx, `SELECT email FROM public.users WHERE id=$1`, userB).Scan(&emailB); err != nil {
			t.Fatalf("load fixture user B email: %v", err)
		}
		authService := newAuthService(t, app, redisClient, &captureMailer{messages: make(chan capturedMail, 2)})
		if _, err := authService.Login(ctx, emailB, "a correct horse battery staple", "integration", "", "", ""); err != nil {
			t.Fatalf("create user B session: %v", err)
		}
		var sessionB uuid.UUID
		if err := admin.QueryRow(ctx, `SELECT id FROM public.refresh_tokens WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1`, userB).Scan(&sessionB); err != nil {
			t.Fatalf("load user B session ID: %v", err)
		}
		response := requestBody(http.MethodDelete, validA, "/v1/auth/sessions/"+sessionB.String(), `{}`)
		if response.Code != http.StatusNotFound {
			t.Fatalf("revoke foreign session returned %d, want 404: %s", response.Code, response.Body.String())
		}
	})

	t.Run("removed membership invalidates existing token", func(t *testing.T) {
		if _, err := admin.Exec(ctx, `DELETE FROM public.memberships WHERE tenant_id=$1 AND user_id=$2`, tenantA, userA); err != nil {
			t.Fatalf("remove tenant A membership: %v", err)
		}
		response := request(validA, pathA)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("token after membership removal status=%d body=%s, want 401", response.Code, response.Body.String())
		}
		assertNoTenantBData(response)
	})
}
