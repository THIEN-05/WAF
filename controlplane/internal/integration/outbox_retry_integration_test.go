//go:build integration

package integration

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/entitlement"
	"github.com/example/wafplatform/controlplane/internal/site"
	"github.com/example/wafplatform/controlplane/internal/snapshot"
	"github.com/google/uuid"
)

func TestOutboxRetryDeadLetterAndConcurrentDispatchIntegration(t *testing.T) {
	ctx, admin, app, redisClient, cleanup := siteIntegrationBase(t)
	userID, tenantID := registerSiteIntegrationUser(t, ctx, admin, app, redisClient, cleanup, "outbox-retry")
	worker := workerRolePool(t, ctx, admin, os.Getenv("DATABASE_URL"), cleanup)
	service := site.Service{Pool: app, Quota: entitlement.Service{Pool: app}}
	repository := snapshot.PostgresRepository{Pool: worker}
	created, err := service.Create(ctx, tenantID, userID, "outbox-"+uuid.NewString())
	if err != nil {
		t.Fatalf("create outbox site fixture: %v", err)
	}

	newFixtureEvent := func() (uuid.UUID, string) {
		t.Helper()
		if _, deleteErr := admin.Exec(ctx, `DELETE FROM public.config_change_outbox WHERE tenant_id=$1`, tenantID); deleteErr != nil {
			t.Fatalf("clear setup outbox rows: %v", deleteErr)
		}
		id := uuid.New()
		payload, marshalErr := json.Marshal(map[string]string{"tenant_id": tenantID.String(), "site_id": created.ID.String()})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, insertErr := admin.Exec(ctx, `INSERT INTO public.config_change_outbox(id,tenant_id,site_id,payload) VALUES($1,$2,$3,$4::jsonb)`, id, tenantID, created.ID, payload); insertErr != nil {
			t.Fatalf("insert outbox fixture: %v", insertErr)
		}
		return id, string(payload)
	}

	t.Run("retry is delayed and eventually dead-lettered", func(t *testing.T) {
		id, _ := newFixtureEvent()
		for attempt := 1; attempt <= 8; attempt++ {
			count, err := repository.DispatchOutbox(ctx, func([]byte) error { return errors.New("simulated NATS outage") })
			if count != 0 || err == nil {
				t.Fatalf("failed publish attempt %d returned count=%d err=%v", attempt, count, err)
			}
			var attempts int
			var deadLettered sql.NullTime
			var available time.Time
			if err = admin.QueryRow(ctx, `SELECT attempts,dead_lettered_at,available_at FROM public.config_change_outbox WHERE id=$1`, id).Scan(&attempts, &deadLettered, &available); err != nil {
				t.Fatalf("read retry state: %v", err)
			}
			if attempts != attempt {
				t.Fatalf("attempt count=%d, want %d", attempts, attempt)
			}
			if attempt < 8 {
				if deadLettered.Valid || !available.After(time.Now()) {
					t.Fatalf("attempt %d not scheduled for backoff: available_at=%s dead_lettered=%v", attempt, available, deadLettered)
				}
				if _, err = admin.Exec(ctx, `UPDATE public.config_change_outbox SET available_at=now()-interval '1 second' WHERE id=$1`, id); err != nil {
					t.Fatalf("make retry due: %v", err)
				}
			} else if !deadLettered.Valid {
				t.Fatal("eighth failed attempt was not dead-lettered")
			}
		}
	})

	t.Run("locked event is not concurrently dispatched twice", func(t *testing.T) {
		id, _ := newFixtureEvent()
		entered, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		firstDone := make(chan error, 1)
		go func() {
			count, err := repository.DispatchOutbox(ctx, func([]byte) error {
				calls.Add(1)
				close(entered)
				<-release
				return nil
			})
			if err == nil && count != 1 {
				err = errors.New("first dispatcher did not claim exactly one row")
			}
			firstDone <- err
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("first dispatcher did not lock the event")
		}
		count, err := repository.DispatchOutbox(ctx, func([]byte) error {
			calls.Add(1)
			return nil
		})
		if err != nil || count != 0 {
			close(release)
			t.Fatalf("second dispatcher count=%d err=%v, want no claimed rows", count, err)
		}
		close(release)
		if err = <-firstDone; err != nil {
			t.Fatal(err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("publish callback count=%d, want 1", got)
		}
		var published sql.NullTime
		if err = admin.QueryRow(ctx, `SELECT published_at FROM public.config_change_outbox WHERE id=$1`, id).Scan(&published); err != nil || !published.Valid {
			t.Fatalf("event not marked published: published_at=%v err=%v", published, err)
		}
	})

	t.Run("publish accepted but acknowledgement lost is redelivered identically", func(t *testing.T) {
		id, wantPayload := newFixtureEvent()
		var firstPayload, secondPayload string
		if _, err := repository.DispatchOutbox(ctx, func(payload []byte) error {
			firstPayload = string(payload)
			return errors.New("simulated crash after NATS accepted publish")
		}); err == nil {
			t.Fatal("simulated post-publish failure was ignored")
		}
		if _, err := admin.Exec(ctx, `UPDATE public.config_change_outbox SET available_at=now()-interval '1 second' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if count, err := repository.DispatchOutbox(ctx, func(payload []byte) error {
			secondPayload = string(payload)
			return nil
		}); err != nil || count != 1 {
			t.Fatalf("redelivery count=%d err=%v", count, err)
		}
		if firstPayload != wantPayload || secondPayload != wantPayload {
			t.Fatalf("redelivery payload changed: first=%s second=%s want=%s", firstPayload, secondPayload, wantPayload)
		}
	})

}
