package snapshot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/platform/secret"
)

func TestEmergencyCommandSigningBindsAudienceAndPayload(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := secret.NewMemory()
	if err = store.Put(context.Background(), "emergency-signing/cmd-v1", private); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	command, err := SignEmergencyCommand(context.Background(), store, "cmd-v1", EmergencyCommand{
		Region: "west-1", EdgeID: "edge-123", Nonce: "nonce-1", ExpiresAt: now.Add(time.Minute),
		Action: "under_attack", Target: "site-1", Payload: json.RawMessage(`{"enabled":true}`),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := hex.DecodeString(command.Signature)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := emergencySigningBytes(command)
	if err != nil || !ed25519.Verify(public, canonical, signature) {
		t.Fatalf("signed command did not verify: %v", err)
	}
	command.EdgeID = "edge-other"
	canonical, err = emergencySigningBytes(command)
	if err != nil || ed25519.Verify(public, canonical, signature) {
		t.Fatal("signature did not bind the edge audience")
	}
}
