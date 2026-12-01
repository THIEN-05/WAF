//go:build integration

package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/platform/nats"
	"github.com/example/wafplatform/controlplane/internal/platform/secret"
	"github.com/example/wafplatform/controlplane/internal/snapshot"
	"github.com/example/wafplatform/pkg/natscontract"
	"github.com/google/uuid"
	natsgo "github.com/nats-io/nats.go"
)

func TestSignedEmergencyCommandPersistsAndPublishesToEdgeSubjectIntegration(t *testing.T) {
	ctx, admin, redisClient := integrationDeps(t)
	cleanup := cleanupForTest(t, admin, redisClient)
	worker := workerRolePool(t, ctx, admin, mustDatabaseURL(t), cleanup)
	region, edgeID := "emergency-"+uuid.NewString(), uuid.New()
	cleanup.region(region)
	cleanup.edge(edgeID)
	if _, err := admin.Exec(ctx, `INSERT INTO public.edges(id,region,provider,status) VALUES($1,$2,'integration','ready')`, edgeID, region); err != nil {
		t.Fatal(err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := secret.NewMemory()
	if err = store.Put(ctx, "emergency-signing/test-kid", privateKey); err != nil {
		t.Fatal(err)
	}
	command, err := snapshot.SignEmergencyCommand(ctx, store, "test-kid", snapshot.EmergencyCommand{
		Region: region, EdgeID: edgeID.String(), Action: "under_attack", Target: "site-1", Payload: json.RawMessage(`{"enabled":true}`),
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err = (snapshot.PostgresRepository{Pool: worker}).EnqueueEmergency(ctx, command); err != nil {
		t.Fatal(err)
	}
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		natsURL = "nats://127.0.0.1:4222"
	}
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatalf("connect NATS: %v", err)
	}
	t.Cleanup(nc.Close)
	if err = nc.ProvisionEmergencyStream(); err != nil {
		t.Fatalf("provision emergency JetStream stream: %v", err)
	}
	if err = nc.ProvisionEmergencyConsumer(region, edgeID.String()); err != nil {
		t.Fatalf("provision edge-scoped durable consumer: %v", err)
	}
	if err = nc.ProvisionEmergencyConsumer(region, edgeID.String()); err != nil {
		t.Fatalf("idempotently verify edge consumer: %v", err)
	}
	adminNATS, err := natsgo.Connect(natsURL)
	if err != nil {
		t.Fatalf("connect NATS for test cleanup: %v", err)
	}
	jetstream, err := adminNATS.JetStream()
	if err != nil {
		adminNATS.Close()
		t.Fatal(err)
	}
	durable, err := natscontract.EmergencyDurableName(region, edgeID.String())
	if err != nil {
		adminNATS.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jetstream.DeleteConsumer("WAF_EMERGENCY", durable); adminNATS.Close() })
	received := make(chan []byte, 1)
	subject := "edge.emergency." + region + "." + edgeID.String()
	unsubscribe, err := nc.Subscribe(subject, func(data []byte) {
		select {
		case received <- append([]byte(nil), data...):
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unsubscribe() })

	count, err := (snapshot.PostgresRepository{Pool: worker}).DispatchEmergency(ctx, nc, 10)
	if err != nil || count != 1 {
		t.Fatalf("dispatch count=%d err=%v", count, err)
	}
	select {
	case raw := <-received:
		var got snapshot.EmergencyCommand
		if err = json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Region != region || got.EdgeID != edgeID.String() || got.Nonce != command.Nonce || got.Signature != command.Signature {
			t.Fatalf("published emergency command audience or signature changed: %+v", got)
		}
		canonical, signErr := json.Marshal(struct {
			KeyID     string          `json:"kid"`
			Region    string          `json:"region"`
			EdgeID    string          `json:"edge_id"`
			Nonce     string          `json:"nonce"`
			ExpiresAt time.Time       `json:"expires_at"`
			Action    string          `json:"action"`
			Target    string          `json:"target"`
			Payload   json.RawMessage `json:"payload,omitempty"`
		}{got.KeyID, got.Region, got.EdgeID, got.Nonce, got.ExpiresAt.UTC(), got.Action, got.Target, got.Payload})
		signature, decodeErr := hex.DecodeString(got.Signature)
		if signErr != nil || decodeErr != nil || !ed25519.Verify(publicKey, append([]byte("waf-edge-emergency-v1\n"), canonical...), signature) {
			t.Fatalf("published emergency signature verification failed: %v", signErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("NATS did not deliver the persisted emergency command")
	}
}
