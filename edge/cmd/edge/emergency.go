package main

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/example/wafplatform/edge/internal/configsync"
	"github.com/example/wafplatform/edge/internal/edgecore"
)

type edgeEmergencyActions struct {
	core   *edgecore.Edge
	tokens *configsync.ChallengeTokens
	drain  chan struct{}
	once   sync.Once
}

func (a *edgeEmergencyActions) BanIP(ip net.IP, ttl time.Duration) error {
	if a == nil || a.core == nil {
		return errors.New("edge access runtime unavailable")
	}
	return a.core.EmergencyBanIP(ip, ttl)
}
func (a *edgeEmergencyActions) PurgeCache(target string) error {
	if a == nil || a.core == nil {
		return errors.New("edge request runtime unavailable")
	}
	return a.core.PurgeCacheTarget(target)
}
func (a *edgeEmergencyActions) SetUnderAttack(enabled bool) error {
	if a == nil || a.core == nil {
		return errors.New("edge request runtime unavailable")
	}
	a.core.SetEmergencyUnderAttack(enabled)
	return nil
}
func (a *edgeEmergencyActions) SetACMEToken(token, value string) error {
	if a == nil || a.tokens == nil {
		return errors.New("HTTP-01 challenge listener is not enabled")
	}
	return a.tokens.Set(token, value)
}
func (a *edgeEmergencyActions) Drain() error {
	if a == nil || a.core == nil {
		return errors.New("edge request runtime unavailable")
	}
	a.core.Drain()
	if a.drain != nil {
		a.once.Do(func() { close(a.drain) })
	}
	return nil
}
