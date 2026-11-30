package configsync

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

type NATSNotifier struct{ conn *nats.Conn }

func NewNATSNotifier(url string) (*NATSNotifier, error) {
	if strings.TrimSpace(url) == "" {
		return nil, errors.New("edge NATS URL is required")
	}
	conn, err := nats.Connect(url, nats.Name("waf-edge-configsync"), nats.Timeout(3*time.Second))
	if err != nil {
		return nil, err
	}
	return &NATSNotifier{conn: conn}, nil
}

func (n *NATSNotifier) Subscribe(ctx context.Context, subject string) (<-chan struct{}, error) {
	if n == nil || n.conn == nil || subject == "" {
		return nil, errors.New("NATS notifier and subject are required")
	}
	updates := make(chan struct{}, 1)
	subscription, err := n.conn.Subscribe(subject, func(*nats.Msg) {
		select {
		case updates <- struct{}{}:
		default: // Config notifications coalesce; the edge always fetches latest.
		}
	})
	if err != nil {
		return nil, err
	}
	if err = n.conn.Flush(); err != nil {
		_ = subscription.Unsubscribe()
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = subscription.Unsubscribe()
	}()
	return updates, nil
}

func (n *NATSNotifier) SubscribeEmergency(ctx context.Context, region, edgeID string) (<-chan []byte, error) {
	if n == nil || n.conn == nil || !validEmergencySubjectPart(region) || !validEmergencySubjectPart(edgeID) {
		return nil, errors.New("NATS notifier and valid emergency audience are required")
	}
	commands := make(chan []byte, 32)
	subject := "edge.emergency." + region + "." + edgeID
	subscription, err := n.conn.Subscribe(subject, func(message *nats.Msg) {
		copy := append([]byte(nil), message.Data...)
		select {
		case commands <- copy:
		case <-ctx.Done():
		}
	})
	if err != nil {
		return nil, err
	}
	if err = n.conn.Flush(); err != nil {
		_ = subscription.Unsubscribe()
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = subscription.Unsubscribe()
	}()
	return commands, nil
}

func validEmergencySubjectPart(value string) bool {
	return value != "" && len(value) <= 64 && !strings.ContainsAny(value, ".*/\\\r\n")
}

func (n *NATSNotifier) Close() {
	if n != nil && n.conn != nil {
		n.conn.Close()
	}
}
