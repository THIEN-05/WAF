package secret

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEncryptedFileStorePersistsCiphertextAndDeletes(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "secret-store")
	key := []byte("0123456789abcdef0123456789abcdef")
	store, err := NewEncryptedFileStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	secretValue := []byte("origin-password-should-not-be-on-disk")
	if err = store.Put(ctx, "edge-secret/origin-1", secretValue); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	path := filepath.Join(dir, entries[0].Name())
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), string(secretValue)) {
		t.Fatal("secret plaintext leaked to disk")
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("secret file mode=%v err=%v", info.Mode().Perm(), statErr)
		}
		info, statErr = os.Stat(dir)
		if statErr != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("secret directory mode=%v err=%v", info.Mode().Perm(), statErr)
		}
	}
	store, err = NewEncryptedFileStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "edge-secret/origin-1")
	if err != nil || string(got) != string(secretValue) {
		t.Fatalf("reopen get=%q err=%v", got, err)
	}
	clear(got)
	if err = store.Delete(ctx, "edge-secret/origin-1"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Get(ctx, "edge-secret/origin-1"); err != ErrNotFound {
		t.Fatalf("get after delete err=%v", err)
	}
}

func TestEncryptedFileStoreRotatesMasterKeyOnRead(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "rotation-store")
	oldKey := []byte("old-key-012345678901234567890123")
	newKey := []byte("new-key-012345678901234567890123")
	oldStore, err := NewEncryptedFileStore(dir, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = oldStore.Put(ctx, "edge-secret/hmac-v1", []byte("old-cookie-key")); err != nil {
		t.Fatal(err)
	}
	rotated, err := NewEncryptedFileStoreWithKeyring(dir, "v2", map[string][]byte{"v1": oldKey, "v2": newKey})
	if err != nil {
		t.Fatal(err)
	}
	value, err := rotated.Get(ctx, "edge-secret/hmac-v1")
	if err != nil || string(value) != "old-cookie-key" {
		t.Fatalf("rotated Get=%q err=%v", value, err)
	}
	clear(value)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var stored encryptedValue
	if err = json.Unmarshal(raw, &stored); err != nil || stored.KeyID != "v2" {
		t.Fatalf("entry kid=%q err=%v", stored.KeyID, err)
	}
}

func TestEncryptedFileStoreRejectsWrongMasterKeyAndUnsafeInputs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	store, err := NewEncryptedFileStore(dir, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Put(context.Background(), "k", []byte("value")); err != nil {
		t.Fatal(err)
	}
	wrong, err := NewEncryptedFileStore(dir, []byte("abcdef0123456789abcdef0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = wrong.Get(context.Background(), "k"); err == nil {
		t.Fatal("wrong master key decrypted an entry")
	}
	if _, err = NewEncryptedFileStore(dir, []byte("short")); err == nil {
		t.Fatal("accepted short master key")
	}
	if err = store.Put(context.Background(), "../escape", []byte("value")); err == nil {
		t.Fatal("accepted an unsafe reference with path traversal")
	}
}
