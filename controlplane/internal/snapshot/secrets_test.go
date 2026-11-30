package snapshot

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/platform/secret"
	"github.com/example/wafplatform/pkg/wafcore"
)

type secretHandlerRepo struct {
	selectorTestRepository
	certEdge string
}

func (r secretHandlerRepo) ResolveEdge(context.Context, *x509.Certificate) (string, string, error) {
	return r.certEdge, r.region, nil
}

func TestEdgeSecretsHandlerEncryptsOnlySnapshotReferencesToAuthenticatedEdge(t *testing.T) {
	ctx := context.Background()
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edgeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const edgeID = "edge-a"
	const secretID = "origin-credential-v2"
	plaintext := []byte("origin-user:highly-sensitive-password")
	snap := wafcore.Snapshot{SchemaVersion: wafcore.SnapshotSchemaVersion, Version: 17, GeneratedAt: time.Now().UTC(), Global: wafcore.GlobalConfig{ManagedRuleset: "managed-v1"}, Sites: []wafcore.Site{testSite("site-a")}}
	snap.Sites[0].Secrets.OriginCredentialIDs = []string{secretID}
	snap.Sites[0].Secrets.Additional = map[string]string{"tls": "tls-reference"}
	signed, err := wafcore.SignSnapshot(snap, "signer-v1", signingKey)
	if err != nil {
		t.Fatal(err)
	}
	objects := &memoryObjects{values: map[string][]byte{"snapshot": signed}}
	store := secret.NewMemory()
	if err = store.Put(ctx, "edge-secret/"+secretID, plaintext); err != nil {
		t.Fatal(err)
	}
	if err = store.Put(ctx, "edge-secret/tls-reference", []byte("certificate-private-key")); err != nil {
		t.Fatal(err)
	}
	repo := secretHandlerRepo{selectorTestRepository: selectorTestRepository{region: "west", edgeID: edgeID, canary: Record{Version: 17, ObjectKey: "snapshot"}}, certEdge: edgeID}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: edgeID}, PublicKey: &edgeKey.PublicKey}
	request := httptest.NewRequest("GET", "/v1/edges/edge-a/secrets", nil)
	request.SetPathValue("edgeID", edgeID)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	recorder := httptest.NewRecorder()
	(EdgeSecretsHandler{Repository: repo, Objects: objects, Secrets: store, PublicKeys: map[string]ed25519.PublicKey{"signer-v1": public}}).ServeHTTP(recorder, request)
	if recorder.Code != 200 || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), string(plaintext)) || strings.Contains(recorder.Body.String(), "certificate-private-key") {
		t.Fatal("plaintext secret leaked in bundle")
	}
	var bundle struct {
		Envelopes []wafcore.SecretEnvelope `json:"envelopes"`
	}
	if err = json.Unmarshal(recorder.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.Envelopes) != 2 {
		t.Fatalf("envelope count=%d", len(bundle.Envelopes))
	}
	found := false
	for _, envelope := range bundle.Envelopes {
		value, decryptErr := wafcore.DecryptSecretEnvelope(edgeID, edgeKey, envelope)
		if decryptErr != nil {
			t.Fatal(decryptErr)
		}
		if envelope.SecretID == secretID {
			found = true
			if string(value) != string(plaintext) {
				t.Fatal("edge got wrong secret")
			}
		}
		clear(value)
		otherKey, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if _, decryptErr = wafcore.DecryptSecretEnvelope("edge-b", otherKey, envelope); decryptErr == nil {
			t.Fatal("another edge decrypted the envelope")
		}
	}
	if !found {
		t.Fatal("origin credential was not enveloped")
	}
}

func TestEdgeSecretsHandlerRejectsMissingMTLSAndWrongPathIdentity(t *testing.T) {
	public, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := wafcore.SignSnapshot(wafcore.Snapshot{SchemaVersion: 1, Version: 1, GeneratedAt: time.Now().UTC(), Global: wafcore.GlobalConfig{ManagedRuleset: "m"}, Sites: []wafcore.Site{testSite("s")}}, "k", signingKey)
	if err != nil {
		t.Fatal(err)
	}
	objects := &memoryObjects{values: map[string][]byte{"snapshot": signed}}
	repo := secretHandlerRepo{selectorTestRepository: selectorTestRepository{region: "r", edgeID: "edge-a", canary: Record{Version: 1, ObjectKey: "snapshot"}}, certEdge: "edge-a"}
	h := EdgeSecretsHandler{Repository: repo, Objects: objects, Secrets: secret.NewMemory(), PublicKeys: map[string]ed25519.PublicKey{"k": public}}
	req := httptest.NewRequest("GET", "/v1/edges/edge-a/secrets", nil)
	req.SetPathValue("edgeID", "edge-a")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != 401 {
		t.Fatalf("no mTLS status=%d", response.Code)
	}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "edge-a"}}
	req = httptest.NewRequest("GET", "/v1/edges/edge-b/secrets", nil)
	req.SetPathValue("edgeID", "edge-b")
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	response = httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != 403 {
		t.Fatalf("wrong edge path status=%d", response.Code)
	}
}
