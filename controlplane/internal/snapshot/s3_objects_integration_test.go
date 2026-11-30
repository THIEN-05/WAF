//go:build integration

package snapshot

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestS3SnapshotObjectRoundTripAndDeleteIntegration(t *testing.T) {
	endpoint := os.Getenv("SNAPSHOT_S3_ENDPOINT")
	if endpoint == "" {
		if os.Getenv("CP_INTEGRATION_REQUIRED") == "1" {
			t.Fatal("required S3 integration endpoint is not configured")
		}
		t.Skip("snapshot S3 integration requires SNAPSHOT_S3_ENDPOINT")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := NewS3Objects(ctx, endpoint,
		envOr("SNAPSHOT_S3_REGION", "us-east-1"),
		envOr("SNAPSHOT_S3_BUCKET", "waf-snapshot-test"),
		os.Getenv("SNAPSHOT_S3_ACCESS_KEY"), os.Getenv("SNAPSHOT_S3_SECRET_KEY"), true)
	if err != nil {
		t.Fatal(err)
	}
	key := "integration/" + uuid.NewString() + ".json"
	want := []byte(`{"schema_version":1,"snapshot":"signed-test-object"}`)
	t.Cleanup(func() { _ = store.Delete(context.Background(), key) })
	if err = store.Put(ctx, key, want); err != nil {
		t.Fatalf("put S3 object: %v", err)
	}
	got, err := store.Get(ctx, key)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("S3 Get()=%q err=%v, want %q", got, err, want)
	}
	if err = store.Delete(ctx, key); err != nil {
		t.Fatalf("delete S3 object: %v", err)
	}
	if _, err = store.Get(ctx, key); err == nil {
		t.Fatal("S3 object remained readable after deletion")
	}
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
