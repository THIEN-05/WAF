//go:build integration

package nats

import (
	"os"
	"testing"
	"time"

	"github.com/example/wafplatform/pkg/natscontract"
	"github.com/google/uuid"
	natsgo "github.com/nats-io/nats.go"
)

func TestEmergencyStreamProvisioningAndPublishAreIdempotentIntegration(t *testing.T) {
	url := os.Getenv("NATS_URL")
	if url == "" {
		if os.Getenv("CP_INTEGRATION_REQUIRED") == "1" {
			t.Fatal("NATS_URL is required")
		}
		t.Skip("NATS_URL is not configured")
	}
	admin, err := natsgo.Connect(url, natsgo.Timeout(3*time.Second))
	if err != nil {
		t.Fatalf("connect NATS admin: %v", err)
	}
	t.Cleanup(admin.Close)
	js, err := admin.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	createdStream := false
	if _, err = js.StreamInfo("WAF_EMERGENCY"); err != nil {
		if err != natsgo.ErrStreamNotFound {
			t.Fatalf("inspect emergency stream: %v", err)
		}
		createdStream = true
	}
	if createdStream {
		t.Cleanup(func() { _ = js.DeleteStream("WAF_EMERGENCY") })
	}
	client, err := Connect(url)
	if err != nil {
		t.Fatalf("connect control-plane NATS client: %v", err)
	}
	t.Cleanup(client.Close)
	if err = client.ProvisionEmergencyStream(); err != nil {
		t.Fatalf("provision emergency stream: %v", err)
	}
	region, edgeID := "provision-"+uuid.NewString(), uuid.NewString()
	if err = client.ProvisionEmergencyConsumer(region, edgeID); err != nil {
		t.Fatalf("provision edge consumer: %v", err)
	}
	if err = client.ProvisionEmergencyConsumer(region, edgeID); err != nil {
		t.Fatalf("idempotently check edge consumer: %v", err)
	}
	durable, err := natscontract.EmergencyDurableName(region, edgeID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.DeleteConsumer("WAF_EMERGENCY", durable) })
	info, err := js.ConsumerInfo("WAF_EMERGENCY", durable)
	if err != nil {
		t.Fatalf("load durable consumer: %v", err)
	}
	wantSubject, err := natscontract.EmergencySubject(region, edgeID)
	if err != nil {
		t.Fatal(err)
	}
	if info.Config.FilterSubject != wantSubject || info.Config.AckPolicy != natsgo.AckExplicitPolicy || info.Config.MaxDeliver != 5 || info.Config.MaxAckPending != 1 {
		t.Fatalf("consumer config=%+v; want edge-scoped explicit-ack consumer", info.Config)
	}
	before, err := js.StreamInfo("WAF_EMERGENCY")
	if err != nil {
		t.Fatal(err)
	}
	messageID := uuid.NewString()
	if err = client.PublishEmergency(wantSubject, messageID, []byte(`{"nonce":"`+messageID+`"}`)); err != nil {
		t.Fatalf("publish emergency command: %v", err)
	}
	if err = client.PublishEmergency(wantSubject, messageID, []byte(`{"nonce":"`+messageID+`"}`)); err != nil {
		t.Fatalf("republish idempotent emergency command: %v", err)
	}
	after, err := js.StreamInfo("WAF_EMERGENCY")
	if err != nil {
		t.Fatal(err)
	}
	if after.State.Msgs != before.State.Msgs+1 {
		t.Fatalf("JetStream messages before=%d after=%d; duplicate message id was not deduplicated", before.State.Msgs, after.State.Msgs)
	}
}
