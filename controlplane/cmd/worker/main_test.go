package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/fleet"
	"github.com/google/uuid"
)

func TestProductionNATSURLRequiresDedicatedUserCredentials(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want bool
	}{
		{"nats://worker:secret@nats:4222", true},
		{"nats://worker@nats:4222", false},
		{"nats://nats:4222", false},
		{"://bad", false},
	} {
		if got := natsURLHasCredentials(test.raw); got != test.want {
			t.Errorf("natsURLHasCredentials(%q)=%v, want %v", test.raw, got, test.want)
		}
	}
}

func TestEdgeRegistrationResponseMatchesEdgeClientWireContract(t *testing.T) {
	id := uuid.MustParse("01900000-0000-7000-8000-000000000001")
	expiresAt := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(edgeRegistrationResponse(fleet.Registration{
		EdgeID: id, Region: "test-region", Certificate: "cert-pem", CACertificate: "ca-pem",
		Serial: "serial-is-not-needed-by-edge", ExpiresAt: expiresAt,
	}))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"edge_id", "region", "certificate_pem", "ca_pem", "expires_at"} {
		if _, ok := fields[field]; !ok {
			t.Errorf("registration response missing edge client field %q: %s", field, raw)
		}
	}
	for _, internalField := range []string{"certificate", "ca_certificate", "serial"} {
		if _, ok := fields[internalField]; ok {
			t.Errorf("registration response leaked internal field %q: %s", internalField, raw)
		}
	}
	if strings.Contains(string(raw), "serial-is-not-needed-by-edge") {
		t.Fatal("registration response exposed certificate serial outside the edge contract")
	}
}
