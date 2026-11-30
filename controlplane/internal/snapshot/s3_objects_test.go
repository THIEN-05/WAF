package snapshot

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestS3ObjectsRejectsInvalidKeysAndEndpoints(t *testing.T) {
	store := &S3Objects{client: &s3.Client{}, bucket: "snapshots"}
	for _, key := range []string{"", "../outside", "snapshots/../outside", "/absolute", "bad\\key", "bad\nkey"} {
		if err := store.validate(key); err == nil {
			t.Errorf("validate(%q) unexpectedly succeeded", key)
		}
	}
	for _, endpoint := range []string{"", "file:///tmp/s3", "http://example.test", "https://user:pass@example.test", "https://example.test/?token=x"} {
		if _, err := NewS3Objects(context.Background(), endpoint, "us-east-1", "snapshots", "access", "secret", false); err == nil {
			t.Errorf("NewS3Objects(%q) unexpectedly succeeded", endpoint)
		}
	}
}
