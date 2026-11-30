//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/platform/secret"
	"github.com/example/wafplatform/controlplane/internal/snapshot"
	"github.com/example/wafplatform/pkg/wafcore"
	"github.com/google/uuid"
)

func TestSnapshotCanarySelectionPromotionAndAbortIntegration(t *testing.T) {
	ctx, admin, redisClient := integrationDeps(t)
	cleanup := cleanupForTest(t, admin, redisClient)
	worker := workerRolePool(t, ctx, admin, mustDatabaseURL(t), cleanup)
	repository := snapshot.PostgresRepository{Pool: worker}

	for _, tc := range []struct {
		name                  string
		errorRate             float64
		wantState             snapshot.RolloutState
		wantLatestVersionStep uint64
	}{
		{name: "healthy_canary_promotes_after_window", wantState: snapshot.RolloutPromoted, wantLatestVersionStep: 1},
		{name: "unhealthy_canary_aborts_and_keeps_last_good", errorRate: 0.9, wantState: snapshot.RolloutAborted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			region := "rollout-" + uuid.NewString()
			cleanup.region(region)
			if _, err := admin.Exec(ctx, `INSERT INTO public.snapshot_rollout_policies(region,canary_group,observation_seconds,max_error_rate,max_block_rate,max_p99_ms) VALUES($1,'canary',1,0.1,0.2,100)`, region); err != nil {
				t.Fatal(err)
			}
			canaryID, stableID := uuid.New(), uuid.New()
			cleanup.edge(canaryID)
			cleanup.edge(stableID)
			for _, edge := range []struct {
				id    uuid.UUID
				group string
			}{{canaryID, "canary"}, {stableID, "stable"}} {
				if _, err := admin.Exec(ctx, `INSERT INTO public.edges(id,region,provider,status,rollout_group) VALUES($1,$2,'integration','ready',$3)`, edge.id, region, edge.group); err != nil {
					t.Fatal(err)
				}
			}

			publish := func() uint64 {
				t.Helper()
				version, err := repository.Reserve(ctx, region)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = repository.Publish(ctx, region, snapshot.Record{Version: version, Checksum: "test-checksum", Signature: []byte("test-signature"), ObjectKey: "test-object"}); err != nil {
					t.Fatal(err)
				}
				return version
			}
			baseline := publish()
			candidate := publish()
			if candidate != baseline+1 {
				t.Fatalf("snapshot versions are not consecutive: baseline=%d candidate=%d", baseline, candidate)
			}
			canary, err := repository.LatestForEdge(ctx, canaryID.String(), region)
			if err != nil || canary.Version != candidate {
				t.Fatalf("canary edge got version=%d err=%v, want candidate %d", canary.Version, err, candidate)
			}
			stable, err := repository.LatestForEdge(ctx, stableID.String(), region)
			if err != nil || stable.Version != baseline {
				t.Fatalf("stable edge got version=%d err=%v, want baseline %d", stable.Version, err, baseline)
			}
			if _, err = admin.Exec(ctx, `UPDATE public.edges SET snapshot_version=$2,last_heartbeat_at=now(),last_heartbeat=$3::jsonb WHERE id=$1`, canaryID, candidate, marshalRolloutHeartbeat(tc.errorRate)); err != nil {
				t.Fatal(err)
			}
			var decisionTime time.Time
			if err = admin.QueryRow(ctx, `SELECT observation_until+interval '1 second' FROM public.snapshot_rollouts WHERE region=$1 AND version=$2`, region, candidate).Scan(&decisionTime); err != nil {
				t.Fatal(err)
			}
			results, err := repository.EvaluateCanaries(ctx, decisionTime)
			if err != nil || len(results) != 1 || results[0].State != tc.wantState {
				t.Fatalf("rollout result=%+v err=%v, want state %s", results, err, tc.wantState)
			}
			latest, err := repository.Latest(ctx, region)
			wantLatest := baseline + tc.wantLatestVersionStep
			if err != nil || latest.Version != wantLatest {
				t.Fatalf("active version=%d err=%v, want %d", latest.Version, err, wantLatest)
			}
		})
	}
}

func TestConcurrentSnapshotRolloutsSerializePerRegionIntegration(t *testing.T) {
	ctx, admin, redisClient := integrationDeps(t)
	cleanup := cleanupForTest(t, admin, redisClient)
	worker := workerRolePool(t, ctx, admin, mustDatabaseURL(t), cleanup)
	repository := snapshot.PostgresRepository{Pool: worker}
	region := "rollout-race-" + uuid.NewString()
	cleanup.region(region)
	if _, err := admin.Exec(ctx, `INSERT INTO public.snapshot_rollout_policies(region,canary_group,observation_seconds,max_error_rate,max_block_rate,max_p99_ms) VALUES($1,'canary',1,0.1,0.2,100)`, region); err != nil {
		t.Fatal(err)
	}
	canaryID := uuid.New()
	cleanup.edge(canaryID)
	if _, err := admin.Exec(ctx, `INSERT INTO public.edges(id,region,provider,status,rollout_group) VALUES($1,$2,'integration','ready','canary')`, canaryID, region); err != nil {
		t.Fatal(err)
	}
	base, err := repository.Reserve(ctx, region)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repository.Publish(ctx, region, snapshot.Record{Version: base, Checksum: "base", Signature: []byte("sig"), ObjectKey: "base-object"}); err != nil {
		t.Fatal(err)
	}
	versions := make([]uint64, 2)
	for i := range versions {
		versions[i], err = repository.Reserve(ctx, region)
		if err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes, inProgress := 0, 0
	otherErrors := []error{}
	for _, version := range versions {
		wg.Add(1)
		go func(version uint64) {
			defer wg.Done()
			_, publishErr := repository.Publish(ctx, region, snapshot.Record{Version: version, Checksum: "candidate", Signature: []byte("sig"), ObjectKey: "candidate-object"})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case publishErr == nil:
				successes++
			case errors.Is(publishErr, snapshot.ErrRolloutInProgress):
				inProgress++
			default:
				otherErrors = append(otherErrors, publishErr)
			}
		}(version)
	}
	wg.Wait()
	if len(otherErrors) != 0 || successes != 1 || inProgress != 1 {
		t.Fatalf("concurrent candidate results success=%d in_progress=%d errors=%v", successes, inProgress, otherErrors)
	}
	var count int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM public.snapshot_rollouts WHERE region=$1 AND state IN ('pending','canary')`, region).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("active rollout rows=%d, want exactly 1", count)
	}
}

func TestSnapshotRetentionKeepsRecentAndFiftyNewestIntegration(t *testing.T) {
	ctx, admin, redisClient := integrationDeps(t)
	cleanup := cleanupForTest(t, admin, redisClient)
	worker := workerRolePool(t, ctx, admin, mustDatabaseURL(t), cleanup)
	repository := snapshot.PostgresRepository{Pool: worker}
	region := "retention-" + uuid.NewString()
	cleanup.region(region)
	seedVersions := make([]int64, 52)
	for i := range seedVersions {
		if err := admin.QueryRow(ctx, `SELECT nextval('public.config_snapshot_global_version_seq')`).Scan(&seedVersions[i]); err != nil {
			t.Fatal(err)
		}
	}
	for i, version := range seedVersions {
		if _, err := admin.Exec(ctx, `INSERT INTO public.config_snapshots(id,scope,version,checksum,signature,object_key,rollout_state,created_at,updated_at) VALUES($1,$2,$3::bigint,'c',decode('','hex'),'object-'||$3::bigint::text,'superseded',CASE WHEN $4::boolean THEN now()-interval '1 day' ELSE now()-interval '40 days' END,now())`, uuid.New(), region, version, i == 0); err != nil {
			t.Fatal(err)
		}
	}
	version, err := repository.Reserve(ctx, region)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := repository.Publish(ctx, region, snapshot.Record{Version: version, Checksum: "new", Signature: []byte("sig"), ObjectKey: "new-object"})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM public.config_snapshots WHERE scope=$1`, region).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 51 {
		t.Fatalf("retained snapshots=%d, want 50 newest + one recent older snapshot", count)
	}
	var recent bool
	if err = admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.config_snapshots WHERE scope=$1 AND version=$2)`, region, seedVersions[0]).Scan(&recent); err != nil {
		t.Fatal(err)
	}
	if !recent {
		t.Fatal("snapshot inside 30-day retention was deleted")
	}
	foundDeleted := false
	expectedDeleted := "object-" + strconv.FormatInt(seedVersions[1], 10)
	for _, key := range removed {
		if key == expectedDeleted {
			foundDeleted = true
		}
	}
	if !foundDeleted {
		t.Fatalf("old object key not returned for post-commit storage cleanup: %v", removed)
	}
}

func TestSnapshotObjectDeletionQueueRetriesAndCleansUpIntegration(t *testing.T) {
	ctx, admin, redisClient := integrationDeps(t)
	cleanup := cleanupForTest(t, admin, redisClient)
	worker := workerRolePool(t, ctx, admin, mustDatabaseURL(t), cleanup)
	repository := snapshot.PostgresRepository{Pool: worker}
	key := "snapshots/retry-" + uuid.NewString() + ".json.gz"
	cleanup.objectKey(key)
	if err := repository.EnqueueObjectDeletion(ctx, key, errors.New("temporary storage failure")); err != nil {
		t.Fatal(err)
	}
	deleter := &retryingObjectDeleter{failuresLeft: 1}
	deleted, err := repository.DispatchObjectDeletions(ctx, deleter, 10)
	if err != nil || deleted != 0 || deleter.calls != 1 {
		t.Fatalf("first deletion attempt count=%d calls=%d err=%v", deleted, deleter.calls, err)
	}
	var attempts int
	if err = admin.QueryRow(ctx, `SELECT attempts FROM public.snapshot_object_delete_queue WHERE object_key=$1`, key).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("queued retry attempts=%d err=%v, want one", attempts, err)
	}
	if _, err = admin.Exec(ctx, `UPDATE public.snapshot_object_delete_queue SET available_at=now() WHERE object_key=$1`, key); err != nil {
		t.Fatal(err)
	}
	deleted, err = repository.DispatchObjectDeletions(ctx, deleter, 10)
	if err != nil || deleted != 1 || deleter.calls != 2 {
		t.Fatalf("successful retry count=%d calls=%d err=%v", deleted, deleter.calls, err)
	}
	var remains int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM public.snapshot_object_delete_queue WHERE object_key=$1`, key).Scan(&remains); err != nil || remains != 0 {
		t.Fatalf("deletion retry queue rows=%d err=%v, want zero", remains, err)
	}
}

func TestSnapshotRollbackDuringCanaryAndAfterPromotionUsesFreshVersionsIntegration(t *testing.T) {
	ctx, admin, redisClient := integrationDeps(t)
	cleanup := cleanupForTest(t, admin, redisClient)
	worker := workerRolePool(t, ctx, admin, mustDatabaseURL(t), cleanup)
	repository := snapshot.PostgresRepository{Pool: worker}
	region := "rollback-" + uuid.NewString()
	cleanup.region(region)
	canaryID := uuid.New()
	cleanup.edge(canaryID)
	if _, err := admin.Exec(ctx, `INSERT INTO public.snapshot_rollout_policies(region,canary_group,observation_seconds,max_error_rate,max_block_rate,max_p99_ms) VALUES($1,'canary',1,0.1,0.2,100)`, region); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `INSERT INTO public.edges(id,region,provider,status,rollout_group) VALUES($1,$2,'integration','ready','canary')`, canaryID, region); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := secret.NewMemory()
	const kid = "rollback-test-kid"
	if err = store.Put(ctx, "snapshot-signing/"+kid, privateKey); err != nil {
		t.Fatal(err)
	}
	objects := snapshot.FileObjects{Root: t.TempDir()}
	builder := snapshot.Builder{Repository: repository, Objects: objects, Signer: snapshot.SecretSigner{Store: store, KeyID: kid}, PublicKeys: map[string]ed25519.PublicKey{kid: publicKey}}
	baseline := publishSignedRolloutSnapshot(t, ctx, repository, objects, region, kid, privateKey, "stable-content")

	// Explicit rollback while the candidate is still in its canary window.
	canaryVersion := publishSignedRolloutSnapshot(t, ctx, repository, objects, region, kid, privateKey, "candidate-during-canary")
	rollbackDuringCanary, err := builder.Rollback(ctx, region, canaryVersion)
	if err != nil {
		t.Fatalf("rollback during canary: %v", err)
	}
	assertRollbackContentAndVersion(t, objects, builder.PublicKeys, rollbackDuringCanary, baseline, "stable-content")

	// A later rollout can promote, and a rollback after promotion must also
	// publish the previous content under a strictly newer global version.
	promotedVersion := publishSignedRolloutSnapshot(t, ctx, repository, objects, region, kid, privateKey, "candidate-after-promotion")
	if _, err = admin.Exec(ctx, `UPDATE public.edges SET snapshot_version=$2,last_heartbeat_at=now(),last_heartbeat=$3::jsonb WHERE id=$1`, canaryID, promotedVersion, marshalRolloutHeartbeat(0)); err != nil {
		t.Fatal(err)
	}
	var decisionTime time.Time
	if err = admin.QueryRow(ctx, `SELECT observation_until+interval '1 second' FROM public.snapshot_rollouts WHERE region=$1 AND version=$2`, region, promotedVersion).Scan(&decisionTime); err != nil {
		t.Fatal(err)
	}
	results, err := repository.EvaluateCanaries(ctx, decisionTime)
	if err != nil || len(results) != 1 || results[0].State != snapshot.RolloutPromoted {
		t.Fatalf("promotion result=%+v err=%v", results, err)
	}
	rollbackAfterPromotion, err := builder.Rollback(ctx, region, promotedVersion)
	if err != nil {
		t.Fatalf("rollback after promotion: %v", err)
	}
	assertRollbackContentAndVersion(t, objects, builder.PublicKeys, rollbackAfterPromotion, promotedVersion, "stable-content")
	latest, err := repository.Latest(ctx, region)
	if err != nil || latest.Version != rollbackAfterPromotion.Version || latest.Version <= promotedVersion {
		t.Fatalf("latest version=%d rollback=%d promoted=%d err=%v", latest.Version, rollbackAfterPromotion.Version, promotedVersion, err)
	}
}

func publishSignedRolloutSnapshot(t *testing.T, ctx context.Context, repository snapshot.PostgresRepository, objects snapshot.Objects, region, kid string, key ed25519.PrivateKey, managedRuleset string) uint64 {
	t.Helper()
	version, err := repository.Reserve(ctx, region)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := wafcore.SignSnapshot(wafcore.Snapshot{SchemaVersion: wafcore.SnapshotSchemaVersion, Version: version, GeneratedAt: time.Now().UTC(), Global: wafcore.GlobalConfig{ManagedRuleset: managedRuleset}}, kid, key)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Checksum  string `json:"checksum_sha256"`
		Signature string `json:"signature_ed25519"`
	}
	if err = json.Unmarshal(signed, &envelope); err != nil {
		t.Fatal(err)
	}
	signature, err := hex.DecodeString(envelope.Signature)
	if err != nil {
		t.Fatal(err)
	}
	keyName := "snapshots/" + region + "/" + strconv.FormatUint(version, 10) + ".json.gz"
	if err = objects.Put(ctx, keyName, signed); err != nil {
		t.Fatal(err)
	}
	if _, err = repository.Publish(ctx, region, snapshot.Record{Version: version, Checksum: envelope.Checksum, Signature: signature, ObjectKey: keyName}); err != nil {
		t.Fatal(err)
	}
	return version
}

func assertRollbackContentAndVersion(t *testing.T, objects snapshot.Objects, keys map[string]ed25519.PublicKey, rollback snapshot.Record, lowerThan uint64, wantRuleset string) {
	t.Helper()
	if rollback.Version <= lowerThan || rollback.RollbackOf == 0 {
		t.Fatalf("rollback version=%d rollback_of=%d must exceed %d", rollback.Version, rollback.RollbackOf, lowerThan)
	}
	raw, err := objects.Get(context.Background(), rollback.ObjectKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := wafcore.VerifySnapshot(raw, keys)
	if err != nil || got.Global.ManagedRuleset != wantRuleset || got.Version != rollback.Version {
		t.Fatalf("rollback content/version=%q/%d err=%v, want %q/%d", got.Global.ManagedRuleset, got.Version, err, wantRuleset, rollback.Version)
	}
}

func marshalRolloutHeartbeat(errorRate float64) string {
	return `{"error_rate":` + strconv.FormatFloat(errorRate, 'f', -1, 64) + `,"block_rate":0.01,"p99_ms":20}`
}

type retryingObjectDeleter struct {
	calls        int
	failuresLeft int
}

func (d *retryingObjectDeleter) Delete(context.Context, string) error {
	d.calls++
	if d.failuresLeft > 0 {
		d.failuresLeft--
		return errors.New("transient object-store failure")
	}
	return nil
}
