package wafcore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
)

const secretEnvelopeVersion = 1

// SecretEnvelope is an edge-addressed envelope. Each call creates an ephemeral
// ECDH key and a fresh random data-encryption key; it contains no plaintext.
type SecretEnvelope struct {
	Version            int    `json:"version"`
	EdgeID             string `json:"edge_id"`
	SecretID           string `json:"secret_id"`
	EphemeralPublicKey []byte `json:"ephemeral_public_key"`
	WrappedKey         []byte `json:"wrapped_key"`
	WrapNonce          []byte `json:"wrap_nonce"`
	Nonce              []byte `json:"nonce"`
	Ciphertext         []byte `json:"ciphertext"`
}

func EncryptSecretForEdge(edgeID, secretID string, recipient *ecdsa.PublicKey, plaintext []byte) (SecretEnvelope, error) {
	if edgeID == "" || secretID == "" || recipient == nil || len(plaintext) == 0 || len(plaintext) > 64<<10 {
		return SecretEnvelope{}, errors.New("invalid edge secret envelope input")
	}
	curve, err := ecdhCurve(recipient.Curve)
	if err != nil {
		return SecretEnvelope{}, err
	}
	recipientKey, err := recipient.ECDH()
	if err != nil {
		return SecretEnvelope{}, fmt.Errorf("convert edge public key: %w", err)
	}
	ephemeral, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return SecretEnvelope{}, err
	}
	shared, err := ephemeral.ECDH(recipientKey)
	if err != nil {
		return SecretEnvelope{}, fmt.Errorf("derive envelope key: %w", err)
	}
	defer clear(shared)
	wrapKey := deriveEnvelopeKey(shared, edgeID, secretID)
	defer clear(wrapKey)
	dek := make([]byte, 32)
	if _, err = rand.Read(dek); err != nil {
		return SecretEnvelope{}, err
	}
	defer clear(dek)
	dataAEAD, err := newEnvelopeAEAD(dek)
	if err != nil {
		return SecretEnvelope{}, err
	}
	wrapAEAD, err := newEnvelopeAEAD(wrapKey)
	if err != nil {
		return SecretEnvelope{}, err
	}
	dataNonce := make([]byte, dataAEAD.NonceSize())
	wrapNonce := make([]byte, wrapAEAD.NonceSize())
	if _, err = rand.Read(dataNonce); err != nil {
		return SecretEnvelope{}, err
	}
	if _, err = rand.Read(wrapNonce); err != nil {
		return SecretEnvelope{}, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(ephemeral.PublicKey())
	if err != nil {
		return SecretEnvelope{}, err
	}
	return SecretEnvelope{
		Version: secretEnvelopeVersion, EdgeID: edgeID, SecretID: secretID,
		EphemeralPublicKey: pubDER,
		WrappedKey:         wrapAEAD.Seal(nil, wrapNonce, dek, envelopeAAD(edgeID, secretID, "key")),
		WrapNonce:          wrapNonce,
		Nonce:              dataNonce,
		Ciphertext:         dataAEAD.Seal(nil, dataNonce, plaintext, envelopeAAD(edgeID, secretID, "value")),
	}, nil
}

func DecryptSecretEnvelope(expectedEdgeID string, recipient *ecdsa.PrivateKey, envelope SecretEnvelope) ([]byte, error) {
	if recipient == nil || expectedEdgeID == "" || envelope.Version != secretEnvelopeVersion || envelope.EdgeID != expectedEdgeID || envelope.SecretID == "" {
		return nil, errors.New("secret envelope identity rejected")
	}
	_, err := ecdhCurve(recipient.Curve)
	if err != nil {
		return nil, err
	}
	privateKey, err := recipient.ECDH()
	if err != nil {
		return nil, fmt.Errorf("convert edge private key: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(envelope.EphemeralPublicKey)
	if err != nil {
		return nil, errors.New("invalid envelope ephemeral key")
	}
	publicECDSA, ok := parsed.(*ecdsa.PublicKey)
	if !ok || publicECDSA.Curve != recipient.Curve {
		return nil, errors.New("envelope key curve mismatch")
	}
	publicKey, err := publicECDSA.ECDH()
	if err != nil {
		return nil, errors.New("invalid envelope ephemeral key")
	}
	shared, err := privateKey.ECDH(publicKey)
	if err != nil {
		return nil, errors.New("envelope key agreement failed")
	}
	defer clear(shared)
	wrapKey := deriveEnvelopeKey(shared, envelope.EdgeID, envelope.SecretID)
	defer clear(wrapKey)
	wrapAEAD, err := newEnvelopeAEAD(wrapKey)
	if err != nil || len(envelope.WrapNonce) != wrapAEAD.NonceSize() {
		return nil, errors.New("invalid envelope wrapped key")
	}
	dek, err := wrapAEAD.Open(nil, envelope.WrapNonce, envelope.WrappedKey, envelopeAAD(envelope.EdgeID, envelope.SecretID, "key"))
	if err != nil {
		return nil, errors.New("envelope wrapped key authentication failed")
	}
	defer clear(dek)
	dataAEAD, err := newEnvelopeAEAD(dek)
	if err != nil || len(envelope.Nonce) != dataAEAD.NonceSize() {
		return nil, errors.New("invalid envelope ciphertext")
	}
	plaintext, err := dataAEAD.Open(nil, envelope.Nonce, envelope.Ciphertext, envelopeAAD(envelope.EdgeID, envelope.SecretID, "value"))
	if err != nil {
		return nil, errors.New("envelope ciphertext authentication failed")
	}
	return plaintext, nil
}

func ecdhCurve(curve elliptic.Curve) (ecdh.Curve, error) {
	switch curve {
	case elliptic.P256():
		return ecdh.P256(), nil
	case elliptic.P384():
		return ecdh.P384(), nil
	default:
		return nil, errors.New("edge secret envelope requires P-256 or P-384")
	}
}

func deriveEnvelopeKey(shared []byte, edgeID, secretID string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("waf-edge-secret-envelope-v1\x00"))
	_, _ = h.Write(shared)
	_, _ = h.Write(envelopeAAD(edgeID, secretID, "wrap"))
	return h.Sum(nil)
}

func envelopeAAD(edgeID, secretID, purpose string) []byte {
	return []byte("waf-edge-secret-envelope-v1\x00" + edgeID + "\x00" + secretID + "\x00" + purpose)
}

func newEnvelopeAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
