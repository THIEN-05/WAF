package nats

import (
	"context"
	"errors"
	"time"

	"github.com/example/wafplatform/pkg/natscontract"
	"github.com/nats-io/nats.go"
)

type Client interface {
	Publish(subject string, data []byte) error
	PublishEmergency(subject, messageID string, data []byte) error
	ProvisionEmergencyStream() error
	ProvisionEmergencyConsumer(region, edgeID string) error
	Subscribe(subject string, handler func([]byte)) (func() error, error)
	Flush() error
	Close()
}

type connection struct {
	conn *nats.Conn
	js   nats.JetStreamContext
}

func Connect(url string) (Client, error) {
	conn, err := nats.Connect(url, nats.Name("waf-control-plane"), nats.Timeout(3*time.Second))
	if err != nil {
		return nil, err
	}
	js, err := conn.JetStream()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &connection{conn: conn, js: js}, nil
}

// ProvisionEmergencyStream is an explicit operator/test operation. Runtime
// worker credentials should not have stream-management permissions.
func (c *connection) ProvisionEmergencyStream() error {
	if c == nil || c.js == nil {
		return errors.New("JetStream context is unavailable")
	}
	stream := &nats.StreamConfig{Name: "WAF_EMERGENCY", Subjects: []string{"edge.emergency.>"}, Retention: nats.LimitsPolicy, Storage: nats.FileStorage, MaxAge: 10 * time.Minute, MaxBytes: 64 << 20, MaxMsgSize: 64 << 10, Replicas: 1}
	if _, err := c.js.AddStream(stream); err != nil {
		if !errors.Is(err, nats.ErrStreamNameAlreadyInUse) {
			return err
		}
		_, err = c.js.UpdateStream(stream)
		return err
	}
	return nil
}

// ProvisionEmergencyConsumer is an operator/enrollment operation. Edge runtime
// users only bind to this consumer and cannot create or broaden its filter.
func (c *connection) ProvisionEmergencyConsumer(region, edgeID string) error {
	if c == nil || c.js == nil {
		return errors.New("JetStream context is unavailable")
	}
	subject, err := natscontract.EmergencySubject(region, edgeID)
	if err != nil {
		return err
	}
	durable, err := natscontract.EmergencyDurableName(region, edgeID)
	if err != nil {
		return err
	}
	if existing, lookupErr := c.js.ConsumerInfo("WAF_EMERGENCY", durable); lookupErr == nil {
		config := existing.Config
		if config.FilterSubject != subject || config.AckPolicy != nats.AckExplicitPolicy || config.MaxDeliver != 5 || config.MaxAckPending != 1 || config.AckWait != 30*time.Second {
			return errors.New("existing JetStream edge consumer has an incompatible configuration")
		}
		return nil
	} else if !errors.Is(lookupErr, nats.ErrConsumerNotFound) {
		return lookupErr
	}
	_, err = c.js.AddConsumer("WAF_EMERGENCY", &nats.ConsumerConfig{
		Durable: durable, FilterSubject: subject, AckPolicy: nats.AckExplicitPolicy,
		AckWait: 30 * time.Second, MaxDeliver: 5, MaxAckPending: 1,
		DeliverPolicy: nats.DeliverAllPolicy, ReplayPolicy: nats.ReplayInstantPolicy,
	})
	if err != nil {
		return err
	}
	return nil
}

func (c *connection) PublishEmergency(subject, messageID string, data []byte) error {
	if c == nil || c.js == nil || subject == "" || messageID == "" {
		return errors.New("emergency JetStream publisher and message id are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := c.js.Publish(subject, data, nats.MsgId(messageID), nats.Context(ctx))
	return err
}

func (c *connection) Publish(subject string, data []byte) error { return c.conn.Publish(subject, data) }
func (c *connection) Flush() error                              { return c.conn.Flush() }
func (c *connection) Close()                                    { c.conn.Close() }
func (c *connection) Subscribe(subject string, handler func([]byte)) (func() error, error) {
	if subject == "" || handler == nil {
		return nil, errors.New("NATS subject and handler are required")
	}
	sub, err := c.conn.Subscribe(subject, func(msg *nats.Msg) { handler(append([]byte(nil), msg.Data...)) })
	if err != nil {
		return nil, err
	}
	if err = c.conn.Flush(); err != nil {
		_ = sub.Unsubscribe()
		return nil, err
	}
	return sub.Unsubscribe, nil
}
