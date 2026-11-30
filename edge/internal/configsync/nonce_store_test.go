package configsync

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestEmergencyNonceSurvivesVerifierRestart(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "runtime", "nonces.json")
	store, err := NewFileNonceStore(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	command := EmergencyCommand{KeyID: "cp-1", Region: "r1", EdgeID: "e1", Nonce: "unique-1", ExpiresAt: now.Add(time.Minute), Action: "drain"}
	bytes, err := EmergencyCommandSigningBytes(command)
	if err != nil {
		t.Fatal(err)
	}
	command.Signature = hex.EncodeToString(ed25519.Sign(priv, bytes))
	first := NewCommandVerifierWithStore(map[string]ed25519.PublicKey{"cp-1": pub}, 100, func() time.Time { return now }, store)
	if err = first.SetAudience("r1", "e1"); err != nil {
		t.Fatal(err)
	}
	if err = first.Verify(command); err != nil {
		t.Fatalf("first command rejected: %v", err)
	}
	secondStore, err := NewFileNonceStore(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	second := NewCommandVerifierWithStore(map[string]ed25519.PublicKey{"cp-1": pub}, 100, func() time.Time { return now }, secondStore)
	if err = second.SetAudience("r1", "e1"); err != nil {
		t.Fatal(err)
	}
	if err = second.Verify(command); err == nil {
		t.Fatal("replayed nonce accepted after verifier restart")
	}
}

func TestHeartbeatJSONUsesFleetContractFields(t *testing.T) {
	value := Heartbeat{SnapshotVersion: 8, SnapshotAgeSeconds: 4, CPUPercent: 10, MemoryBytes: 2048, RPS: 3, ErrorRate: .1, BlockRate: .2, P99Millis: 12.5, CertificateExpiry: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), LogDropped: 2}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"snapshot_version", "snapshot_age_seconds", "cpu_percent", "memory_bytes", "rps", "error_rate", "block_rate", "p99_ms", "certificate_expiry", "log_dropped"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("heartbeat missing CP field %q: %s", key, raw)
		}
	}
	for _, obsolete := range []string{"snapshot_age", "requests_per_sec", "errors_per_sec", "p99"} {
		if _, ok := decoded[obsolete]; ok {
			t.Errorf("heartbeat has non-contract field %q", obsolete)
		}
	}
}

func TestEmergencyCommandJSONRejectsUnknownAndTrailingFields(t *testing.T) {
	for _, raw := range []string{
		`{"kid":"k","region":"r","edge_id":"e","nonce":"n","expires_at":"2026-11-30T12:01:00Z","action":"drain","signature":"00","unexpected":"x"}`,
		`{"kid":"k","region":"r","edge_id":"e","nonce":"n","expires_at":"2026-11-30T12:01:00Z","action":"drain","signature":"00"}{}`,
	} {
		var command EmergencyCommand
		if err := decodeEmergencyCommand([]byte(raw), &command); err == nil {
			t.Fatalf("accepted malformed/unknown-field command %s", raw)
		}
	}
}
