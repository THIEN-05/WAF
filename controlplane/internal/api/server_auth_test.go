package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/auth"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestRequireAuthRejectsJWTAlgorithmConfusion(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{private: privateKey, jwtKeyID: "active-1", identityOK: func(_ context.Context, _, _ uuid.UUID, _ string) bool { return true }}
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	claims := validAccessClaims()

	valid, err := signAccessToken(t, jwt.SigningMethodEdDSA, claims, privateKey, "active-1")
	if err != nil {
		t.Fatal(err)
	}
	validRequest := httptest.NewRequest(http.MethodGet, "/protected", nil)
	validRequest.Header.Set("Authorization", "Bearer "+valid)
	validResponse := httptest.NewRecorder()
	protected.ServeHTTP(validResponse, validRequest)
	if validResponse.Code != http.StatusNoContent {
		t.Fatalf("valid EdDSA token status=%d", validResponse.Code)
	}

	cases := []struct {
		name   string
		method jwt.SigningMethod
		claims jwt.MapClaims
		kid    string
		secret any
	}{
		{name: "HS256 key confusion", method: jwt.SigningMethodHS256, claims: validAccessClaims(), kid: "active-1", secret: []byte(publicKey)},
		{name: "none", method: jwt.SigningMethodNone, claims: validAccessClaims(), kid: "active-1", secret: jwt.UnsafeAllowNoneSignatureType},
		{name: "missing kid", method: jwt.SigningMethodEdDSA, claims: validAccessClaims(), secret: privateKey},
		{name: "unknown rotated key", method: jwt.SigningMethodEdDSA, claims: validAccessClaims(), kid: "retired-0", secret: privateKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token, signErr := signAccessToken(t, tc.method, tc.claims, tc.secret, tc.kid)
			if signErr != nil {
				t.Fatal(signErr)
			}
			assertUnauthorized(t, protected, token)
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(jwt.MapClaims)
	}{
		{"missing exp", func(c jwt.MapClaims) { delete(c, "exp") }},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{"future nbf", func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(time.Minute).Unix() }},
		{"future iat", func(c jwt.MapClaims) { c["iat"] = time.Now().Add(time.Minute).Unix() }},
		{"wrong audience", func(c jwt.MapClaims) { c["aud"] = "other-service" }},
		{"wrong issuer", func(c jwt.MapClaims) { c["iss"] = "other-issuer" }},
		{"missing iat", func(c jwt.MapClaims) { delete(c, "iat") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := validAccessClaims()
			tc.mutate(bad)
			token, signErr := signAccessToken(t, jwt.SigningMethodEdDSA, bad, privateKey, "active-1")
			if signErr != nil {
				t.Fatal(signErr)
			}
			assertUnauthorized(t, protected, token)
		})
	}

	t.Run("membership role mismatch", func(t *testing.T) {
		membershipServer := &Server{private: privateKey, jwtKeyID: "active-1", identityOK: func(_ context.Context, _, _ uuid.UUID, role string) bool { return role == "admin" }}
		middleware := membershipServer.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		assertUnauthorized(t, middleware, valid)
	})
}

func validAccessClaims() jwt.MapClaims {
	return jwt.MapClaims{"sub": uuid.NewString(), "tenant_id": uuid.NewString(), "role": "owner", "iss": auth.AccessTokenIssuer, "aud": auth.AccessTokenAudience, "iat": time.Now().Add(-time.Second).Unix(), "exp": time.Now().Add(time.Minute).Unix()}
}

func signAccessToken(t *testing.T, method jwt.SigningMethod, claims jwt.MapClaims, key any, kid string) (string, error) {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	return token.SignedString(key)
}

func assertUnauthorized(t *testing.T, handler http.Handler, token string) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid access token accepted: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAPIKeyScopesAndUserOnlyEndpoints(t *testing.T) {
	server := &Server{}
	keyPrincipal := principal{userID: uuid.New(), tenantID: uuid.New(), role: "owner", apiKey: true, scopes: []string{"sites:read"}}
	requestWithPrincipal := func(p principal) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/protected", nil)
		return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
	}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	allowed := httptest.NewRecorder()
	server.requireAPIKeyScope("sites:read")(endpoint).ServeHTTP(allowed, requestWithPrincipal(keyPrincipal))
	if allowed.Code != http.StatusNoContent {
		t.Fatalf("matching scope status=%d body=%s", allowed.Code, allowed.Body.String())
	}

	denied := httptest.NewRecorder()
	server.requireAPIKeyScope("analytics:read")(endpoint).ServeHTTP(denied, requestWithPrincipal(keyPrincipal))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("missing scope status=%d, want 403", denied.Code)
	}

	userOnly := httptest.NewRecorder()
	server.requireUserSession(endpoint).ServeHTTP(userOnly, requestWithPrincipal(keyPrincipal))
	if userOnly.Code != http.StatusForbidden {
		t.Fatalf("API key used user-session route status=%d, want 403", userOnly.Code)
	}
}
