package snapshot

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/example/wafplatform/controlplane/internal/platform/secret"
	"github.com/example/wafplatform/pkg/wafcore"
)

// EdgeSecretsHandler delivers only references present in the signed snapshot
// selected for this edge. The SecretStore value is encrypted to the verified
// edge certificate before it leaves the control plane.
type EdgeSecretsHandler struct {
	Repository EdgeSecretRepository
	Objects    Objects
	Secrets    secret.Store
	PublicKeys map[string]ed25519.PublicKey
}

type EdgeSecretRepository interface {
	EdgeSnapshotSelector
	EdgeIdentityResolver
}

func (h EdgeSecretsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	if h.Repository == nil || h.Objects == nil || h.Secrets == nil {
		http.Error(w, "edge secret service unavailable", http.StatusServiceUnavailable)
		return
	}
	cert := r.TLS.PeerCertificates[0]
	edgeID, region, err := h.Repository.ResolveEdge(r.Context(), cert)
	if err != nil || edgeID == "" || !certificateNamesEdge(cert, edgeID) {
		http.Error(w, "edge identity is not registered", http.StatusForbidden)
		return
	}
	if requested := strings.TrimSpace(r.PathValue("edgeID")); requested == "" || requested != edgeID {
		http.Error(w, "edge identity is not registered", http.StatusForbidden)
		return
	}
	record, err := h.Repository.LatestForEdge(r.Context(), edgeID, region)
	if err != nil {
		http.Error(w, "snapshot unavailable", http.StatusServiceUnavailable)
		return
	}
	raw, err := h.Objects.Get(r.Context(), record.ObjectKey)
	if err != nil {
		http.Error(w, "snapshot unavailable", http.StatusServiceUnavailable)
		return
	}
	signed, err := wafcore.VerifySnapshot(raw, h.PublicKeys)
	if err != nil || signed.Version != record.Version {
		http.Error(w, "snapshot unavailable", http.StatusServiceUnavailable)
		return
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		http.Error(w, "edge certificate key type is unsupported", http.StatusUnauthorized)
		return
	}
	refs := secretReferences(signed)
	if len(refs) > 2048 {
		http.Error(w, "edge secret bundle exceeds limits", http.StatusRequestEntityTooLarge)
		return
	}
	envelopes := make([]wafcore.SecretEnvelope, 0, len(refs))
	total := 0
	for _, ref := range refs {
		value, getErr := h.Secrets.Get(r.Context(), "edge-secret/"+ref)
		if getErr != nil || len(value) == 0 || len(value) > 64<<10 {
			clear(value)
			http.Error(w, "edge secret bundle unavailable", http.StatusServiceUnavailable)
			return
		}
		envelope, encryptErr := wafcore.EncryptSecretForEdge(edgeID, ref, publicKey, value)
		total += len(envelope.Ciphertext)
		clear(value)
		if encryptErr != nil || total > 4<<20 {
			http.Error(w, "edge secret bundle unavailable", http.StatusServiceUnavailable)
			return
		}
		envelopes = append(envelopes, envelope)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err = json.NewEncoder(w).Encode(struct {
		Envelopes []wafcore.SecretEnvelope `json:"envelopes"`
	}{Envelopes: envelopes}); err != nil {
		return
	}
}

func secretReferences(snapshot wafcore.Snapshot) []string {
	set := make(map[string]struct{})
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" && len(id) <= 128 {
			set[id] = struct{}{}
		}
	}
	for _, site := range snapshot.Sites {
		add(site.Secrets.ChallengeHMACKeyID)
		for _, id := range site.Secrets.PreviousChallengeHMACKeyIDs {
			add(id)
		}
		for _, id := range site.Secrets.OriginCredentialIDs {
			add(id)
		}
		for _, id := range site.Secrets.Additional {
			add(id)
		}
	}
	refs := make([]string, 0, len(set))
	for id := range set {
		refs = append(refs, id)
	}
	sort.Strings(refs)
	return refs
}
