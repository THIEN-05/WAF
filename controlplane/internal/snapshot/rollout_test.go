package snapshot

import (
	"testing"
	"time"
)

func TestRolloutTransitionsAndCanaryObservation(t *testing.T) {
	valid := [][2]RolloutState{{RolloutPending, RolloutCanary}, {RolloutPending, RolloutPromoted}, {RolloutPending, RolloutAborted}, {RolloutCanary, RolloutPromoted}, {RolloutCanary, RolloutAborted}, {RolloutCanary, RolloutRolledBack}, {RolloutPromoted, RolloutRolledBack}}
	for _, pair := range valid {
		if !CanTransitionRollout(pair[0], pair[1]) {
			t.Errorf("transition %s -> %s should be valid", pair[0], pair[1])
		}
	}
	invalid := [][2]RolloutState{{RolloutPending, RolloutRolledBack}, {RolloutAborted, RolloutCanary}, {RolloutRolledBack, RolloutPromoted}, {RolloutPromoted, RolloutCanary}}
	for _, pair := range invalid {
		if CanTransitionRollout(pair[0], pair[1]) {
			t.Errorf("transition %s -> %s should be invalid", pair[0], pair[1])
		}
	}

	policy := RolloutPolicy{CanaryGroup: "canary", ObservationWindow: time.Minute, MaxErrorRate: .05, MaxBlockRate: .2, MaxP99: 500 * time.Millisecond}
	until := time.Unix(100, 0)
	good := CanaryObservation{EdgeCount: 2, Applied: 2, ErrorRate: .01, BlockRate: .1, P99: 200 * time.Millisecond}
	if ok, _ := policy.ShouldPromote(until.Add(-time.Second), until, good); ok {
		t.Fatal("rollout promoted before observation window ended")
	}
	if ok, why := policy.ShouldPromote(until, until, good); !ok {
		t.Fatalf("healthy canary rejected: %s", why)
	}
	for name, observation := range map[string]CanaryObservation{
		"missing canary report": {EdgeCount: 2, Applied: 1, ErrorRate: .01, BlockRate: .1, P99: time.Millisecond},
		"error rate":            {EdgeCount: 2, Applied: 2, ErrorRate: .06, BlockRate: .1, P99: time.Millisecond},
		"block rate":            {EdgeCount: 2, Applied: 2, ErrorRate: .01, BlockRate: .21, P99: time.Millisecond},
		"latency":               {EdgeCount: 2, Applied: 2, ErrorRate: .01, BlockRate: .1, P99: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if ok, _ := policy.ShouldPromote(until, until, observation); ok {
				t.Fatal("unsafe canary promoted")
			}
		})
	}
}

func TestCanaryObservationClockAndFreshnessDecisionBoundaries(t *testing.T) {
	windowEnd := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	policy := RolloutPolicy{CanaryGroup: "canary", ObservationWindow: time.Minute, MaxErrorRate: .1, MaxBlockRate: .2, MaxP99: 100 * time.Millisecond}
	passing := CanaryObservation{EdgeCount: 2, Applied: 2, ErrorRate: .1, BlockRate: .2, P99: 100 * time.Millisecond}
	if ok, reason := policy.ShouldPromote(windowEnd.Add(-time.Nanosecond), windowEnd, passing); ok || reason != "observation window is still open" {
		t.Fatalf("before window end: promoted=%v reason=%q", ok, reason)
	}
	if ok, reason := policy.ShouldPromote(windowEnd, windowEnd, passing); !ok {
		t.Fatalf("at window boundary should pass inclusive thresholds: %q", reason)
	}
	for name, observation := range map[string]CanaryObservation{
		"no canary edges":      {EdgeCount: 0, Applied: 0},
		"no heartbeat reports": {EdgeCount: 2, Applied: 0},
		"partial reports":      {EdgeCount: 2, Applied: 1},
	} {
		t.Run(name, func(t *testing.T) {
			if ok, reason := policy.ShouldPromote(windowEnd.Add(time.Second), windowEnd, observation); ok || reason == "" {
				t.Fatalf("unsafe observation promoted=%v reason=%q", ok, reason)
			}
		})
	}
}
