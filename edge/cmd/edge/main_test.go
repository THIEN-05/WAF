package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/wafplatform/edge/internal/edgecore"
	"github.com/example/wafplatform/pkg/wafcore"
)

func TestLoadSampleYAMLSnapshotNeedsExplicitDevelopmentFlag(t *testing.T) {
	path := filepath.Join("..", "..", "..", "test", "fixtures", "snapshot.sample.yaml")
	t.Setenv("EDGE_ENV", "development")
	t.Setenv("EDGE_DEV_UNSIGNED", "")
	t.Setenv("EDGE_SNAPSHOT_FILE", path)
	if _, err := loadSnapshot(); err == nil {
		t.Fatal("unsigned fixture accepted without opt-in")
	}
	t.Setenv("EDGE_DEV_UNSIGNED", "1")
	snapshot, err := loadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Version != 1842 || len(snapshot.Sites) != 1 || snapshot.Sites[0].ID != "site_001" {
		t.Fatalf("unexpected sample snapshot: %#v", snapshot)
	}
}

func TestLoadChallengesReadsConfiguredOperatorFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "challenges.json")
	if err := os.WriteFile(path, []byte(`{"token":"proof"}`), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := loadChallenges(path)
	if err != nil || got["token"] != "proof" {
		t.Fatalf("loadChallenges=%v err=%v", got, err)
	}
}

func TestEmergencyDrainSignalIsIdempotent(t *testing.T) {
	core := edgecore.New(nil, "drain-test")
	defer core.Close()
	drain := make(chan struct{})
	actions := &edgeEmergencyActions{core: core, drain: drain}
	if err := actions.Drain(); err != nil {
		t.Fatal(err)
	}
	if err := actions.Drain(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-drain:
	default:
		t.Fatal("drain command did not notify HTTP server shutdown loop")
	}
}

func TestLoadSnapshotUnsignedJSONDevelopmentFallbackReadsConfiguredFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	snapshot := wafcore.Snapshot{SchemaVersion: 1, Version: 91, GeneratedAt: time.Now().UTC(), Global: wafcore.GlobalConfig{ManagedRuleset: "test"}}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDGE_ENV", "development")
	t.Setenv("EDGE_DEV_UNSIGNED", "1")
	t.Setenv("EDGE_SNAPSHOT_FILE", path)
	t.Setenv("EDGE_LAST_KNOWN_GOOD", "")
	got, err := loadSnapshot()
	if err != nil || got.Version != 91 {
		t.Fatalf("loadSnapshot version=%d err=%v", got.Version, err)
	}
}

func TestProductionLoadSnapshotUsesSignedLastKnownGoodForCP(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := wafcore.Snapshot{SchemaVersion: 1, Version: 42, GeneratedAt: time.Now().UTC(), Global: wafcore.GlobalConfig{ManagedRuleset: "test"}}
	raw, err := wafcore.SignSnapshot(snapshot, "signing", priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "last-good.snapshot")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDGE_ENV", "production")
	t.Setenv("EDGE_CONTROL_PLANE_URL", "https://cp.example.test")
	t.Setenv("EDGE_SNAPSHOT_FILE", "")
	t.Setenv("EDGE_LAST_KNOWN_GOOD", path)
	t.Setenv("EDGE_PUBLIC_KEYS", "signing="+base64.StdEncoding.EncodeToString(pub))
	t.Setenv("EDGE_PUBLIC_KEYS_FILE", "")
	got, err := loadSnapshot()
	if err != nil || got.Version != 42 {
		t.Fatalf("LKG version=%d err=%v", got.Version, err)
	}
}

func TestLoadChallengeKeyringRequiresStrongAndSelectableKeys(t *testing.T) {
	t.Setenv("EDGE_CHALLENGE_HMAC_KEYS", "")
	t.Setenv("EDGE_CHALLENGE_HMAC_ACTIVE_KEY_ID", "")
	if keyring, err := loadChallengeKeyring(); err != nil || keyring != nil {
		t.Fatalf("empty keyring=%v err=%v", keyring, err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	t.Setenv("EDGE_CHALLENGE_HMAC_KEYS", "v1="+encoded+",v2="+encoded)
	t.Setenv("EDGE_CHALLENGE_HMAC_ACTIVE_KEY_ID", "v2")
	keyring, err := loadChallengeKeyring()
	if err != nil {
		t.Fatal(err)
	}
	if keyring.ActiveKeyID() != "v2" {
		t.Fatalf("active key id=%q", keyring.ActiveKeyID())
	}
	if _, ok := keyring.Key("v1"); !ok {
		t.Fatal("old key was not retained for cookie verification")
	}
	t.Setenv("EDGE_CHALLENGE_HMAC_ACTIVE_KEY_ID", "missing")
	if _, err = loadChallengeKeyring(); err == nil {
		t.Fatal("missing active key accepted")
	}
	t.Setenv("EDGE_CHALLENGE_HMAC_KEYS", "short="+base64.StdEncoding.EncodeToString([]byte("short")))
	t.Setenv("EDGE_CHALLENGE_HMAC_ACTIVE_KEY_ID", "short")
	if _, err = loadChallengeKeyring(); err == nil {
		t.Fatal("weak key accepted")
	}
}
