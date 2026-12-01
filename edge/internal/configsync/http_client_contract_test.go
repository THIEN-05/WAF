package configsync

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPClientMatchesWorkerEnrollmentAndHeartbeatContract(t *testing.T) {
	const edgeID = "01900000-0000-7000-8000-000000000001"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method=%s, want POST", r.Method)
		}
		switch r.URL.Path {
		case "/internal/edges/register":
			if got := r.Header.Get("Authorization"); got != "" {
				t.Errorf("bootstrap token must use the worker request contract, not Authorization header")
			}
			var request struct {
				Token string `json:"token"`
				CSR   string `json:"csr"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode bootstrap request: %v", err)
			}
			if request.Token != "one-time-bootstrap-token" || request.CSR != "bootstrap-csr" {
				t.Errorf("bootstrap body does not match worker contract: token-present=%t csr=%q", request.Token != "", request.CSR)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"edge_id": edgeID, "region": "test-region", "certificate_pem": "edge-cert",
				"ca_pem": "edge-ca", "expires_at": time.Now().Add(time.Hour),
			})
		case "/internal/edges/renew":
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode renewal request: %v", err)
			}
			if request["csr"] != "renewal-csr" || request["csr_pem"] != "" {
				t.Errorf("renewal body must use csr field: %#v", request)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"certificate_pem": "renewed-cert", "ca_pem": "edge-ca", "expires_at": time.Now().Add(2 * time.Hour),
			})
		case "/internal/heartbeat":
			var heartbeat Heartbeat
			if err := json.NewDecoder(r.Body).Decode(&heartbeat); err != nil {
				t.Errorf("decode heartbeat: %v", err)
			}
			if heartbeat.SnapshotVersion != 7 || heartbeat.RPS != 12 {
				t.Errorf("heartbeat values=%+v", heartbeat)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected worker path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	roots := x509.NewCertPool()
	serverCert, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(serverCert)
	client, err := NewHTTPClient(server.URL, roots, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	registration, err := client.Register(ctx, "one-time-bootstrap-token", []byte("bootstrap-csr"))
	if err != nil {
		t.Fatalf("register against worker contract: %v", err)
	}
	if registration.EdgeID != edgeID || registration.Region != "test-region" || registration.CertificatePEM != "edge-cert" || registration.CAPEM != "edge-ca" || registration.ExpiresAt.IsZero() {
		t.Fatalf("registration response not decoded: %+v", registration)
	}

	issued, err := client.RenewCertificate(ctx, edgeID, []byte("renewal-csr"))
	if err != nil {
		t.Fatalf("renew against worker contract: %v", err)
	}
	if issued.CertificatePEM != "renewed-cert" || issued.CAPEM != "edge-ca" || issued.ExpiresAt.IsZero() {
		t.Fatalf("renewal response not decoded: %+v", issued)
	}

	if err := client.SendHeartbeat(ctx, edgeID, Heartbeat{SnapshotVersion: 7, RPS: 12}); err != nil {
		t.Fatalf("heartbeat against worker contract: %v", err)
	}
}
