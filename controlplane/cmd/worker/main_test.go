package main

import "testing"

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
