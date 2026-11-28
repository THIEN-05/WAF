package fleet

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestEdgeStateTransitions(t *testing.T) {
	states := []State{Registering, Ready, Degraded, Draining, Offline, Decommissioned}
	allowed := map[[2]State]bool{
		{Registering, Ready}:       true,
		{Ready, Degraded}:          true,
		{Ready, Draining}:          true,
		{Ready, Offline}:           true,
		{Degraded, Ready}:          true,
		{Degraded, Draining}:       true,
		{Degraded, Offline}:        true,
		{Draining, Offline}:        true,
		{Draining, Decommissioned}: true,
		{Offline, Decommissioned}:  true,
	}
	for _, from := range states {
		for _, to := range states {
			if got, want := CanTransition(from, to), allowed[[2]State{from, to}]; got != want {
				t.Errorf("CanTransition(%s, %s)=%v, want %v", from, to, got, want)
			}
		}
	}
}

func TestPlanDNSHysteresisAndSafety(t *testing.T) {
	a, b, c, d := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	plan := PlanDNS([]DNSCandidate{{ID: a, HealthyStreak: 2}, {ID: b, HealthyStreak: 3}, {ID: c, Present: true, UnhealthyStreak: 3}, {ID: d, Present: true}}, 3, 1)
	if len(plan) != 2 || !plan[0].Add || plan[0].EdgeID != b || plan[1].Add || plan[1].EdgeID != c {
		t.Fatalf("unexpected DNS plan: %+v", plan)
	}
	last := PlanDNS([]DNSCandidate{{ID: a, Present: true, UnhealthyStreak: 99}}, 1, 10)
	if len(last) != 0 {
		t.Fatalf("planned withdrawal of final edge: %+v", last)
	}
	limited := PlanDNS([]DNSCandidate{{ID: a, Present: true, UnhealthyStreak: 3}, {ID: b, Present: true, UnhealthyStreak: 3}, {ID: c, Present: true}}, 1, 1)
	if len(limited) != 1 {
		t.Fatalf("withdrawal cap ignored: %+v", limited)
	}
}

func TestPlanDNSDoesNotAddBeforeConsecutiveHealthyObservations(t *testing.T) {
	id := uuid.New()
	for streak := 0; streak < 3; streak++ {
		got := PlanDNS([]DNSCandidate{{ID: id, HealthyStreak: streak}}, 3, 1)
		if streak < 3 && len(got) != 0 {
			t.Fatalf("edge added after only %d healthy observations: %+v", streak, got)
		}
	}
	got := PlanDNS([]DNSCandidate{{ID: id, HealthyStreak: 3}}, 3, 1)
	if len(got) != 1 || !got[0].Add || got[0].EdgeID != id {
		t.Fatalf("edge not added after hysteresis threshold: %+v", got)
	}
}

func TestAuthorityIssuesBoundClientCertificateAndRejectsExpiry(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ca, caPEM, err := NewDevelopmentAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored-by-issuer"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	id := uuid.New()
	certPEM, serial, notAfter, err := ca.IssueCSR(csrPEM, id, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(caPEM) == 0 || serial == "" || !notAfter.Equal(now.Add(time.Hour)) || !ca.VerifyEdgeCertificate(cert, id, now) {
		t.Fatal("issued certificate did not satisfy edge identity contract")
	}
	if ca.VerifyEdgeCertificate(cert, id, now.Add(2*time.Hour)) {
		t.Fatal("expired edge certificate accepted")
	}
	if ca.VerifyEdgeCertificate(cert, uuid.New(), now) {
		t.Fatal("certificate accepted for different edge")
	}
}

func TestAuthorityOverwritesUntrustedCSRIdentityAndExtensions(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ca, caPEM, err := NewDevelopmentAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "attacker-controlled"},
		DNSNames: []string{"victim.example"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}, // CA=true
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x07, 0x80}},       // keyCertSign
		},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	edgeID := uuid.New()
	issued, _, _, err := ca.IssueCSR(csr, edgeID, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(issued)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != edgeID.String() || len(leaf.DNSNames) != 0 || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("issuer retained untrusted CSR attributes: subject=%q dns=%v ca=%v keyUsage=%v eku=%v", leaf.Subject.CommonName, leaf.DNSNames, leaf.IsCA, leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if len(caPEM) == 0 {
		t.Fatal("test CA certificate is empty")
	}
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "weak"}}, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = ca.IssueCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: weakCSRDER}), edgeID, now, time.Hour); err == nil {
		t.Fatal("RSA key below 2048 bits was accepted")
	}
	corrupt := append([]byte(nil), csr...)
	corrupt[len(corrupt)-20] ^= 0xff
	if _, _, _, err = ca.IssueCSR(corrupt, edgeID, now, time.Hour); err == nil {
		t.Fatal("CSR with invalid signature was accepted")
	}
}
