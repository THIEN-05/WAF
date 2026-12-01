package snapshot

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/example/wafplatform/controlplane/internal/platform/secret"
	"github.com/google/uuid"
)

type EmergencyCommand struct {
	KeyID     string          `json:"kid"`
	Region    string          `json:"region"`
	EdgeID    string          `json:"edge_id"`
	Nonce     string          `json:"nonce"`
	ExpiresAt time.Time       `json:"expires_at"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Signature string          `json:"signature"`
}

type EmergencyPublisher interface {
	PublishEmergency(subject, messageID string, data []byte) error
	Flush() error
}

func SignEmergencyCommand(ctx context.Context, store secret.Store, keyID string, command EmergencyCommand, now time.Time) (EmergencyCommand, error) {
	if store == nil || keyID == "" || !validEmergencyAudience(command.Region, command.EdgeID) || !validEmergencyAction(command.Action) {
		return EmergencyCommand{}, errors.New("invalid emergency command")
	}
	if command.Nonce == "" {
		command.Nonce = uuid.NewString()
	}
	if command.ExpiresAt.IsZero() {
		command.ExpiresAt = now.Add(time.Minute)
	}
	if !command.ExpiresAt.After(now) || command.ExpiresAt.Sub(now) > 5*time.Minute || len(command.Nonce) > 128 || len(command.Payload) > 48<<10 {
		return EmergencyCommand{}, errors.New("emergency command nonce/expiry/size rejected")
	}
	privateBytes, err := store.Get(ctx, "emergency-signing/"+keyID)
	if err != nil {
		return EmergencyCommand{}, fmt.Errorf("load emergency signing key: %w", err)
	}
	defer clear(privateBytes)
	if len(privateBytes) != ed25519.PrivateKeySize {
		return EmergencyCommand{}, errors.New("invalid emergency signing key")
	}
	command.KeyID = keyID
	command.ExpiresAt = command.ExpiresAt.UTC()
	canonical, err := emergencySigningBytes(command)
	if err != nil {
		return EmergencyCommand{}, err
	}
	command.Signature = hex.EncodeToString(ed25519.Sign(ed25519.PrivateKey(privateBytes), canonical))
	return command, nil
}

func emergencySigningBytes(c EmergencyCommand) ([]byte, error) {
	canonical, err := json.Marshal(struct {
		KeyID     string          `json:"kid"`
		Region    string          `json:"region"`
		EdgeID    string          `json:"edge_id"`
		Nonce     string          `json:"nonce"`
		ExpiresAt time.Time       `json:"expires_at"`
		Action    string          `json:"action"`
		Target    string          `json:"target"`
		Payload   json.RawMessage `json:"payload,omitempty"`
	}{c.KeyID, c.Region, c.EdgeID, c.Nonce, c.ExpiresAt.UTC(), c.Action, c.Target, c.Payload})
	if err != nil {
		return nil, err
	}
	return append([]byte("waf-edge-emergency-v1\n"), canonical...), nil
}

func validEmergencyAction(action string) bool {
	switch action {
	case "ban_ip", "purge_cache", "under_attack", "acme_token", "drain":
		return true
	default:
		return false
	}
}

func validEmergencyAudience(region, edgeID string) bool {
	if region == "" || edgeID == "" || len(region) > 64 || len(edgeID) > 64 {
		return false
	}
	return !strings.ContainsAny(region+edgeID, ".*/\\\r\n")
}

// Enqueue stores the signed command before dispatch. Consumers reject a
// duplicate nonce if a publish succeeds but the DB acknowledgement is lost.
func (p PostgresRepository) EnqueueEmergency(ctx context.Context, command EmergencyCommand) error {
	if p.Pool == nil || !validEmergencyAudience(command.Region, command.EdgeID) || !validEmergencyAction(command.Action) || command.Nonce == "" || command.Signature == "" {
		return errors.New("invalid signed emergency command")
	}
	encoded, err := json.Marshal(command)
	if err != nil {
		return err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	edgeUUID, err := uuid.Parse(command.EdgeID)
	if err != nil {
		return errors.New("emergency edge id must be a UUID")
	}
	tag, err := p.Pool.Exec(ctx, `INSERT INTO public.edge_emergency_commands(id,region,edge_id,nonce,expires_at,action,command)
SELECT $1,$2,e.id,$4,$5,$6,$7::jsonb FROM public.edges e
WHERE e.id=$3 AND e.region=$2 AND e.status IN ('ready','active') AND e.compromised_at IS NULL`, id, command.Region, edgeUUID, command.Nonce, command.ExpiresAt, command.Action, encoded)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("emergency edge is not active in the requested region")
	}
	return nil
}

func (p PostgresRepository) DispatchEmergency(ctx context.Context, publisher EmergencyPublisher, limit int) (int, error) {
	if p.Pool == nil || publisher == nil {
		return 0, errors.New("emergency DB and NATS publisher are required")
	}
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT c.id,c.region,c.edge_id::text,c.command::text FROM public.edge_emergency_commands c
JOIN public.edges e ON e.id=c.edge_id AND e.region=c.region AND e.status IN ('ready','active') AND e.compromised_at IS NULL
WHERE c.published_at IS NULL AND c.expires_at>now() ORDER BY c.created_at,c.id LIMIT $1 FOR UPDATE OF c SKIP LOCKED`, limit)
	if err != nil {
		return 0, err
	}
	type pending struct {
		id                      uuid.UUID
		region, edgeID, command string
	}
	var batch []pending
	for rows.Next() {
		var item pending
		if err = rows.Scan(&item.id, &item.region, &item.edgeID, &item.command); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, item := range batch {
		if !validEmergencyAudience(item.region, item.edgeID) {
			return 0, errors.New("invalid emergency command subject")
		}
		var command EmergencyCommand
		if err = json.Unmarshal([]byte(item.command), &command); err != nil || command.Nonce == "" {
			return 0, errors.New("stored emergency command is invalid")
		}
		if err = publisher.PublishEmergency("edge.emergency."+item.region+"."+item.edgeID, command.Nonce, []byte(item.command)); err != nil {
			return 0, err
		}
		if err = publisher.Flush(); err != nil {
			return 0, err
		}
		if _, err = tx.Exec(ctx, `UPDATE public.edge_emergency_commands SET published_at=now() WHERE id=$1`, item.id); err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(batch), nil
}
