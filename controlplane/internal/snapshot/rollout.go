package snapshot

import (
	"errors"
	"time"
)

type RolloutState string

const (
	RolloutPending    RolloutState = "pending"
	RolloutCanary     RolloutState = "canary"
	RolloutPromoted   RolloutState = "promoted"
	RolloutAborted    RolloutState = "aborted"
	RolloutRolledBack RolloutState = "rolled_back"
)

var ErrInvalidRolloutTransition = errors.New("invalid snapshot rollout transition")

func CanTransitionRollout(from, to RolloutState) bool {
	switch from {
	case RolloutPending:
		return to == RolloutCanary || to == RolloutPromoted || to == RolloutAborted
	case RolloutCanary:
		return to == RolloutPromoted || to == RolloutAborted || to == RolloutRolledBack
	case RolloutPromoted:
		return to == RolloutRolledBack
	case RolloutAborted, RolloutRolledBack:
		return false
	default:
		return false
	}
}

type RolloutPolicy struct {
	CanaryGroup       string
	ObservationWindow time.Duration
	MaxErrorRate      float64
	MaxBlockRate      float64
	MaxP99            time.Duration
}

func (p RolloutPolicy) Validate() error {
	if p.ObservationWindow < time.Second || p.ObservationWindow > 24*time.Hour ||
		p.MaxErrorRate < 0 || p.MaxErrorRate > 1 || p.MaxBlockRate < 0 || p.MaxBlockRate > 1 || p.MaxP99 < 0 {
		return errors.New("invalid snapshot rollout policy")
	}
	return nil
}

type CanaryObservation struct {
	EdgeCount int
	Applied   int
	ErrorRate float64
	BlockRate float64
	P99       time.Duration
}

func (p RolloutPolicy) ShouldPromote(now, observationUntil time.Time, o CanaryObservation) (bool, string) {
	if err := p.Validate(); err != nil {
		return false, "invalid rollout policy"
	}
	if o.ErrorRate > p.MaxErrorRate {
		return false, "canary error rate exceeded threshold"
	}
	if o.BlockRate > p.MaxBlockRate {
		return false, "canary block rate exceeded threshold"
	}
	if o.P99 > p.MaxP99 {
		return false, "canary p99 exceeded threshold"
	}
	if now.Before(observationUntil) {
		return false, "observation window is still open"
	}
	if o.EdgeCount == 0 || o.Applied != o.EdgeCount {
		return false, "not all canary edges reported the candidate version"
	}
	return true, "canary observation passed"
}
