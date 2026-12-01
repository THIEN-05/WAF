//go:build integration

package configsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/example/wafplatform/pkg/natscontract"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
)

func TestEmergencyJetStreamDeliverySurvivesEdgeDisconnectIntegration(t *testing.T) {
	url := os.Getenv("EDGE_NATS_URL")
	if url == "" {
		url = os.Getenv("NATS_URL")
	}
	if url == "" {
		if os.Getenv("CP_INTEGRATION_REQUIRED") == "1" {
			t.Fatal("EDGE_NATS_URL or NATS_URL is required")
		}
		t.Skip("NATS_URL is not configured")
	}
	admin, err := nats.Connect(url, nats.Timeout(3*time.Second))
	if err != nil {
		t.Fatalf("connect NATS: %v", err)
	}
	t.Cleanup(admin.Close)
	js, err := admin.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	_, err = js.AddStream(&nats.StreamConfig{Name: "WAF_EMERGENCY", Subjects: []string{"edge.emergency.>"}, Retention: nats.LimitsPolicy, Storage: nats.FileStorage, MaxAge: 10 * time.Minute, MaxBytes: 64 << 20, MaxMsgSize: 64 << 10, Replicas: 1})
	createdStream := err == nil
	if err != nil && err != nats.ErrStreamNameAlreadyInUse {
		t.Fatalf("ensure emergency stream: %v", err)
	}
	if createdStream {
		t.Cleanup(func() { _ = js.DeleteStream("WAF_EMERGENCY") })
	}
	region, edgeID := "jetstream-"+uuid.NewString(), uuid.NewString()
	subject, err := natscontract.EmergencySubject(region, edgeID)
	if err != nil {
		t.Fatal(err)
	}
	durable, err := natscontract.EmergencyDurableName(region, edgeID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = js.AddConsumer("WAF_EMERGENCY", &nats.ConsumerConfig{Durable: durable, FilterSubject: subject, AckPolicy: nats.AckExplicitPolicy, AckWait: 30 * time.Second, MaxDeliver: 5, MaxAckPending: 1, DeliverPolicy: nats.DeliverAllPolicy, ReplayPolicy: nats.ReplayInstantPolicy}); err != nil {
		t.Fatalf("pre-provision edge consumer: %v", err)
	}
	t.Cleanup(func() { _ = js.DeleteConsumer("WAF_EMERGENCY", durable) })
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	command := EmergencyCommand{KeyID: "it-kid", Region: region, EdgeID: edgeID, Nonce: uuid.NewString(), ExpiresAt: now.Add(time.Minute), Action: "drain"}
	canonical, err := EmergencyCommandSigningBytes(command)
	if err != nil {
		t.Fatal(err)
	}
	command.Signature = hex.EncodeToString(ed25519.Sign(priv, canonical))
	raw, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = js.Publish(subject, raw, nats.MsgId(command.Nonce)); err != nil {
		t.Fatalf("persist command while edge is disconnected: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	notifier, err := NewNATSNotifier(url)
	if err != nil {
		t.Fatalf("connect edge notifier: %v", err)
	}
	deliveries, err := notifier.SubscribeEmergency(ctx, region, edgeID)
	if err != nil {
		notifier.Close()
		cancel()
		t.Fatalf("subscribe durable edge consumer: %v", err)
	}
	select {
	case delivery := <-deliveries:
		if string(delivery.Data) != string(raw) {
			t.Fatalf("durable command changed: %s", delivery.Data)
		}
		var received EmergencyCommand
		if err = json.Unmarshal(delivery.Data, &received); err != nil {
			t.Fatal(err)
		}
		if received.Nonce != command.Nonce || !ed25519.Verify(pub, canonical, mustDecodeCommandSignature(t, received.Signature)) {
			t.Fatal("durable delivery signature or nonce mismatch")
		}
		if err = delivery.Nak(); err != nil {
			t.Fatalf("NACK transient command delivery: %v", err)
		}
		select {
		case retried := <-deliveries:
			if string(retried.Data) != string(raw) {
				t.Fatal("NATS redelivery changed signed command bytes")
			}
			if err = retried.Ack(); err != nil {
				t.Fatalf("ack retried command: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("JetStream did not redeliver NACKed emergency command")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("JetStream did not deliver the command published while edge was disconnected")
	}
	cancel()
	notifier.Close()
}

func mustDecodeCommandSignature(t *testing.T, encoded string) []byte {
	t.Helper()
	signature, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
