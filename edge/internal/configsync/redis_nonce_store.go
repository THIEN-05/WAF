package configsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisNonceStore shares emergency-command replay protection across edge
// processes. Redis SET NX is the atomic claim; the key expires with the signed
// command so the store remains bounded by command lifetime.
type RedisNonceStore struct {
	client *redis.Client
	prefix string
}

func NewRedisNonceStore(client *redis.Client, prefix string) (*RedisNonceStore, error) {
	prefix = strings.TrimSpace(prefix)
	if client == nil || prefix == "" || len(prefix) > 128 || strings.ContainsAny(prefix, " \t\r\n") {
		return nil, errors.New("redis replay client and valid key prefix are required")
	}
	return &RedisNonceStore{client: client, prefix: prefix}, nil
}

func (s *RedisNonceStore) Use(nonce string, expiresAt, now time.Time) (bool, error) {
	if s == nil || s.client == nil || nonce == "" || len(nonce) > 128 || !expiresAt.After(now) || expiresAt.Sub(now) > 5*time.Minute {
		return false, errors.New("invalid emergency replay nonce")
	}
	keyDigest := sha256.Sum256([]byte(nonce))
	key := s.prefix + ":" + hex.EncodeToString(keyDigest[:])
	ttl := expiresAt.Sub(now)
	// Redis treats a zero TTL as a persistent key. Keep even near-expiry
	// commands bounded, while never accepting keys beyond verifier policy.
	if ttl < time.Second {
		ttl = time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	claimed, err := s.client.SetNX(ctx, key, "1", ttl).Result()
	if err != nil {
		return false, errors.New("shared emergency replay store unavailable")
	}
	return !claimed, nil
}

func (s *RedisNonceStore) Exists(nonce string, _ time.Time) (bool, error) {
	if s == nil || s.client == nil || nonce == "" || len(nonce) > 128 {
		return false, errors.New("invalid emergency replay nonce")
	}
	keyDigest := sha256.Sum256([]byte(nonce))
	key := s.prefix + ":" + hex.EncodeToString(keyDigest[:])
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	exists, err := s.client.Exists(ctx, key).Result()
	if err != nil {
		return false, errors.New("shared emergency replay store unavailable")
	}
	return exists != 0, nil
}
