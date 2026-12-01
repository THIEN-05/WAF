package configsync

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var ErrReplayStoreUnavailable = errors.New("emergency replay store unavailable")

// NonceStore atomically records a nonce until its command expires. Implementors
// must reject duplicate nonces across verifier instances sharing the store.
type NonceStore interface {
	Use(nonce string, expiresAt, now time.Time) (alreadyUsed bool, err error)
	Exists(nonce string, now time.Time) (exists bool, err error)
}

type MemoryNonceStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
	max  int
}

func NewMemoryNonceStore(max int, _ func() time.Time) *MemoryNonceStore {
	if max < 1 {
		max = 10000
	}
	return &MemoryNonceStore{seen: make(map[string]time.Time), max: max}
}

func (s *MemoryNonceStore) Use(nonce string, expiresAt, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for value, expiry := range s.seen {
		if !expiry.After(now) {
			delete(s.seen, value)
		}
	}
	if _, ok := s.seen[nonce]; ok {
		return true, nil
	}
	if len(s.seen) >= s.max {
		return false, errors.New("replay cache full")
	}
	s.seen[nonce] = expiresAt
	return false, nil
}

func (s *MemoryNonceStore) Exists(nonce string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for value, expiry := range s.seen {
		if !expiry.After(now) {
			delete(s.seen, value)
		}
	}
	expiry, ok := s.seen[nonce]
	return ok && expiry.After(now), nil
}

// FileNonceStore is a small single-process durable replay store. Its file must
// live outside the repository on a local filesystem with atomic rename.
type FileNonceStore struct {
	mu   sync.Mutex
	path string
	max  int
}

func NewFileNonceStore(path string, max int) (*FileNonceStore, error) {
	if path == "" {
		return nil, errors.New("nonce store path is required")
	}
	if max < 1 {
		max = 10000
	}
	return &FileNonceStore{path: filepath.Clean(path), max: max}, nil
}

func (s *FileNonceStore) Use(nonce string, expiresAt, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]time.Time{}
	if raw, err := os.ReadFile(s.path); err == nil {
		if err = json.Unmarshal(raw, &seen); err != nil {
			return false, errors.New("nonce store is corrupt")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for value, expiry := range seen {
		if !expiry.After(now) {
			delete(seen, value)
		}
	}
	if _, ok := seen[nonce]; ok {
		return true, nil
	}
	if len(seen) >= s.max {
		return false, errors.New("replay cache full")
	}
	seen[nonce] = expiresAt
	raw, err := json.Marshal(seen)
	if err != nil {
		return false, err
	}
	dir := filepath.Dir(s.path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".nonce-*.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(raw)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = os.Rename(tmpName, s.path); err != nil {
		return false, err
	}
	return false, nil
}

func (s *FileNonceStore) Exists(nonce string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]time.Time{}
	if raw, err := os.ReadFile(s.path); err == nil {
		if err = json.Unmarshal(raw, &seen); err != nil {
			return false, errors.New("nonce store is corrupt")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	expiry, ok := seen[nonce]
	return ok && expiry.After(now), nil
}
