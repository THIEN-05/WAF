package secret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EncryptedFileStore is a durable development store. The directory contains
// only AES-GCM ciphertext; the 32-byte master key must be supplied separately
// from a protected file or an external KMS. It is not an HSM implementation.
type EncryptedFileStore struct {
	dir    string
	active string
	aeads  map[string]cipher.AEAD
}

type encryptedValue struct {
	Version int    `json:"version"`
	KeyID   string `json:"kid"`
	Nonce   []byte `json:"nonce"`
	Cipher  []byte `json:"ciphertext"`
}

func NewEncryptedFileStore(dir string, masterKey []byte) (*EncryptedFileStore, error) {
	return NewEncryptedFileStoreWithKeyring(dir, "v1", map[string][]byte{"v1": masterKey})
}

// NewEncryptedFileStoreWithKeyring opens existing data with active and
// previous master keys. Reading an old entry migrates it to the active key.
func NewEncryptedFileStoreWithKeyring(dir, activeKeyID string, masterKeys map[string][]byte) (*EncryptedFileStore, error) {
	if strings.TrimSpace(dir) == "" || activeKeyID == "" || len(activeKeyID) > 64 || len(masterKeys) == 0 {
		return nil, errors.New("secret store directory and active keyring are required")
	}
	if _, ok := masterKeys[activeKeyID]; !ok {
		return nil, errors.New("active SecretStore key is missing from keyring")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, errors.New("resolve secret store directory")
	}
	if err = os.MkdirAll(absolute, 0700); err != nil {
		return nil, errors.New("create secret store directory")
	}
	// #nosec G302 -- directories need execute/search permission; 0700 is owner-only.
	if err = os.Chmod(absolute, 0700); err != nil {
		return nil, errors.New("protect secret store directory")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("secret store path must be a real directory")
	}
	aeads := make(map[string]cipher.AEAD, len(masterKeys))
	for keyID, masterKey := range masterKeys {
		if keyID == "" || len(keyID) > 64 || len(masterKey) != 32 {
			return nil, errors.New("SecretStore master keys must have valid ids and be 32 bytes")
		}
		block, cipherErr := aes.NewCipher(masterKey)
		if cipherErr != nil {
			return nil, errors.New("initialize SecretStore encryption")
		}
		aead, cipherErr := cipher.NewGCM(block)
		if cipherErr != nil {
			return nil, errors.New("initialize SecretStore encryption")
		}
		aeads[keyID] = aead
	}
	return &EncryptedFileStore{dir: absolute, active: activeKeyID, aeads: aeads}, nil
}

func (s *EncryptedFileStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := validateStoreKey(key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := s.path(key)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("secret store entry is not a regular file")
	}
	// #nosec G304 -- path is the SHA-256 of a validated logical key under the private store directory.
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("read secret store entry")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 128<<10))
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil || len(raw) >= 128<<10 {
		return nil, errors.New("secret store entry exceeds limit")
	}
	var stored encryptedValue
	if err = json.Unmarshal(raw, &stored); err != nil || stored.Version != 1 || stored.KeyID == "" {
		return nil, errors.New("secret store entry is corrupt")
	}
	aead, ok := s.aeads[stored.KeyID]
	if !ok || len(stored.Nonce) != aead.NonceSize() {
		return nil, errors.New("SecretStore entry uses an unavailable key")
	}
	plain, err := aead.Open(nil, stored.Nonce, stored.Cipher, []byte("waf-secret-store-v1\x00"+key))
	if err != nil {
		return nil, errors.New("secret store entry authentication failed")
	}
	if stored.KeyID != s.active {
		if err = s.Put(ctx, key, plain); err != nil {
			clear(plain)
			return nil, errors.New("rotate SecretStore entry")
		}
	}
	return plain, nil
}

func (s *EncryptedFileStore) Put(ctx context.Context, key string, value []byte) error {
	if err := validateStoreKey(key); err != nil {
		return err
	}
	if len(value) == 0 || len(value) > 64<<10 {
		return errors.New("secret value exceeds limit")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	aead := s.aeads[s.active]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return errors.New("generate secret store nonce")
	}
	ciphertext := aead.Seal(nil, nonce, value, []byte("waf-secret-store-v1\x00"+key))
	raw, err := json.Marshal(encryptedValue{Version: 1, KeyID: s.active, Nonce: nonce, Cipher: ciphertext})
	if err != nil {
		return errors.New("encode secret store entry")
	}
	path := s.path(key)
	if info, statErr := os.Lstat(path); statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("secret store entry is not a regular file")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return errors.New("inspect secret store entry")
	}
	tmp, err := os.CreateTemp(s.dir, ".secret-*.tmp")
	if err != nil {
		return errors.New("create secret store entry")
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
		return errors.New("write secret store entry")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return errors.New("publish secret store entry")
	}
	return nil
}

func (s *EncryptedFileStore) Delete(ctx context.Context, key string) error {
	if err := validateStoreKey(key); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(s.path(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("delete secret store entry")
	}
	return nil
}

func (s *EncryptedFileStore) path(key string) string {
	digest := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(digest[:])+".json")
}

func validateStoreKey(key string) error {
	if key == "" || len(key) > 512 || strings.ContainsRune(key, '\x00') {
		return errors.New("invalid secret store key")
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." {
			return errors.New("invalid secret store key")
		}
	}
	return nil
}
