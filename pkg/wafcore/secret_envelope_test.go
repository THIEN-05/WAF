package wafcore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func TestSecretEnvelopeIsBoundToOneEdgeAndAuthenticatesCiphertext(t *testing.T) {
	edgeA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edgeB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("sample-secret-must-not-appear-in-envelope")
	envelope, err := EncryptSecretForEdge("edge-a", "origin-credential-1", &edgeA.PublicKey, secret)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, secret) {
		t.Fatal("plaintext secret appears in serialized envelope")
	}
	got, err := DecryptSecretEnvelope("edge-a", edgeA, envelope)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("edge A decrypt = %q, err=%v", got, err)
	}
	clear(got)
	if _, err = DecryptSecretEnvelope("edge-b", edgeB, envelope); err == nil {
		t.Fatal("edge B decrypted edge A envelope")
	}
	if _, err = DecryptSecretEnvelope("edge-b", edgeA, envelope); err == nil {
		t.Fatal("mismatched expected edge identity accepted")
	}
	tampered := envelope
	tampered.Ciphertext = append([]byte(nil), envelope.Ciphertext...)
	tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 0xff
	if _, err = DecryptSecretEnvelope("edge-a", edgeA, tampered); err == nil {
		t.Fatal("tampered envelope ciphertext accepted")
	}
}
