//go:build integration

package configsync

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisNonceStoreIsSharedAcrossVerifierInstancesIntegration(t *testing.T) {
	address := os.Getenv("REDIS_ADDR")
	if address == "" {
		if os.Getenv("CP_INTEGRATION_REQUIRED") == "1" {
			t.Fatal("REDIS_ADDR is required for shared replay integration")
		}
		t.Skip("REDIS_ADDR is unset")
	}
	client := redis.NewClient(&redis.Options{Addr: address, ReadTimeout: time.Second, WriteTimeout: time.Second})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(t.Context()).Err(); err != nil {
		t.Fatalf("Redis ping: %v", err)
	}
	prefix := "waf:test:replay:" + time.Now().UTC().Format("20060102150405.000000000")
	first, err := NewRedisNonceStore(client, prefix)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRedisNonceStore(client, prefix)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	used, err := first.Use("same-command-nonce", now.Add(time.Minute), now)
	if err != nil || used {
		t.Fatalf("first claim used=%v err=%v", used, err)
	}
	used, err = second.Use("same-command-nonce", now.Add(time.Minute), now)
	if err != nil || !used {
		t.Fatalf("second process replay used=%v err=%v", used, err)
	}
	used, err = second.Use("expired-command-nonce", now.Add(-time.Second), now)
	if err == nil || used {
		t.Fatalf("expired nonce accepted used=%v err=%v", used, err)
	}
	if used, err = first.Use("short-lived-command-nonce", now.Add(time.Nanosecond), now); err != nil || used {
		t.Fatalf("short-lived nonce claim used=%v err=%v", used, err)
	}
	shortKey := prefix + ":" + nonceDigest("short-lived-command-nonce")
	if ttl := client.TTL(t.Context(), shortKey).Val(); ttl <= 0 || ttl > time.Second {
		t.Fatalf("near-expiry replay key TTL=%s, want bounded positive TTL", ttl)
	}
}

func nonceDigest(nonce string) string {
	digest := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(digest[:])
}
