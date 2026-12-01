package configsync

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/example/wafplatform/pkg/natscontract"
	"github.com/nats-io/nats.go"
)

type NATSNotifier struct {
	conn *nats.Conn
	js   nats.JetStreamContext
}

func NewNATSNotifier(url string) (*NATSNotifier, error) {
	if strings.TrimSpace(url) == "" {
		return nil, errors.New("edge NATS URL is required")
	}
	conn, err := nats.Connect(url, nats.Name("waf-edge-configsync"), nats.Timeout(3*time.Second))
	if err != nil {
		return nil, err
	}
	js, err := conn.JetStream()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &NATSNotifier{conn: conn, js: js}, nil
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

func (n *NATSNotifier) SubscribeEmergency(ctx context.Context, region, edgeID string) (<-chan EmergencyDelivery, error) {
	if n == nil || n.conn == nil || n.js == nil {
		return nil, errors.New("NATS notifier and valid emergency audience are required")
	}
	subject, err := natscontract.EmergencySubject(region, edgeID)
	if err != nil {
		return nil, err
	}
	durable, err := natscontract.EmergencyDurableName(region, edgeID)
	if err != nil {
		return nil, err
	}
	subscription, err := n.js.PullSubscribe(subject, durable, nats.Bind("WAF_EMERGENCY", durable))
	if err != nil {
		return nil, err
	}
	commands := make(chan EmergencyDelivery, 32)
	go func() {
		defer close(commands)
		defer func() { _ = subscription.Unsubscribe() }()
		for ctx.Err() == nil {
			messages, fetchErr := subscription.Fetch(1, nats.MaxWait(time.Second))
			if fetchErr != nil {
				if errors.Is(fetchErr, nats.ErrTimeout) || errors.Is(fetchErr, context.DeadlineExceeded) {
					continue
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
					continue
				}
			}
			for _, message := range messages {
				delivery := EmergencyDelivery{Data: append([]byte(nil), message.Data...), Ack: func() error { return message.Ack() }, Nak: func() error { return message.NakWithDelay(time.Second) }}
				select {
				case commands <- delivery:
				case <-ctx.Done():
					_ = message.NakWithDelay(time.Second)
					return
				}
			}
		}
	}()
	return commands, nil
}

func (n *NATSNotifier) Close() {
	if n != nil && n.conn != nil {
		n.conn.Close()
	}
}
