package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/example/wafplatform/controlplane/internal/fleet"
	"github.com/example/wafplatform/controlplane/internal/platform/db"
	platformnats "github.com/example/wafplatform/controlplane/internal/platform/nats"
	"github.com/example/wafplatform/controlplane/internal/platform/secret"
	"github.com/example/wafplatform/controlplane/internal/snapshot"
	"github.com/google/uuid"
)

func main() {
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("worker stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	databaseURL := os.Getenv("WORKER_DATABASE_URL")
	if databaseURL == "" {
		databaseURL = os.Getenv("DATABASE_URL")
	}
	if databaseURL == "" {
		return errors.New("WORKER_DATABASE_URL is required")
	}
	pool, err := db.OpenWorker(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	natsURL := env("NATS_URL", "nats://127.0.0.1:4222")
	if strings.EqualFold(os.Getenv("APP_ENV"), "production") && !natsURLHasCredentials(natsURL) {
		return errors.New("production worker requires an authenticated NATS_URL with a dedicated worker user")
	}
	nc, err := platformnats.Connect(natsURL)
	if err != nil {
		return fmt.Errorf("connect NATS: %w", err)
	}
	defer nc.Close()
	keyID := env("SNAPSHOT_SIGNING_KEY_ID", "cp-1")
	secrets, err := workerSecretStore(ctx)
	if err != nil {
		return err
	}
	initialSigningKey, err := readInitialSnapshotSigningKey(os.Getenv("SNAPSHOT_SIGNING_PRIVATE_KEY_FILE"))
	if err != nil {
		return err
	}
	defer clear(initialSigningKey)
	private, err := loadOrProvisionSigningKey(ctx, secrets, keyID, initialSigningKey)
	if err != nil {
		return err
	}
	objects, err := snapshotObjectsFromEnv(ctx)
	if err != nil {
		return err
	}
	region := env("SNAPSHOT_REGION", "local")
	repository := snapshot.PostgresRepository{Pool: pool.Pool}
	builder := &snapshot.Builder{
		Repository: repository,
		Objects:    objects,
		Signer:     snapshot.SecretSigner{Store: secrets, KeyID: keyID},
		PublicKeys: map[string]ed25519.PublicKey{keyID: private.Public().(ed25519.PublicKey)},
		OnWarning: func(w snapshot.Warning) {
			log.Printf("snapshot site warning: site_id=%q reason=%q", w.SiteID, w.Message)
			alertCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if alertErr := repository.WarnSite(alertCtx, w.SiteID, w.Message); alertErr != nil {
				log.Printf("snapshot site warning could not be persisted: site_id=%q error=%q", w.SiteID, alertErr.Error())
			}
		},
	}
	triggers := make(chan struct{}, 1)
	unsubscribe, err := nc.Subscribe("config.changed", func([]byte) {
		select {
		case triggers <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return fmt.Errorf("subscribe config.changed: %w", err)
	}
	defer func() { _ = unsubscribe() }()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				dispatchCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				n, dispatchErr := repository.DispatchOutbox(dispatchCtx, func(payload []byte) error {
					if publishErr := nc.Publish("config.changed", payload); publishErr != nil {
						return publishErr
					}
					return nc.Flush()
				})
				cancel()
				if dispatchErr != nil {
					log.Printf("config outbox dispatch failed: %q", dispatchErr.Error())
				}
				if n > 0 {
					log.Printf("config outbox events published: count=%d", n)
				}
				emergencyCtx, emergencyCancel := context.WithTimeout(ctx, 3*time.Second)
				emergencyCount, emergencyErr := repository.DispatchEmergency(emergencyCtx, nc, 100)
				emergencyCancel()
				if emergencyErr != nil {
					log.Printf("emergency command dispatch failed: %q", emergencyErr.Error())
				}
				if emergencyCount > 0 {
					log.Printf("emergency commands published: count=%d", emergencyCount)
				}
				deleteCtx, deleteCancel := context.WithTimeout(ctx, 5*time.Second)
				deleted, deleteErr := repository.DispatchObjectDeletions(deleteCtx, objects, 100)
				deleteCancel()
				if deleteErr != nil {
					log.Printf("snapshot object deletion retry failed: %q", deleteErr.Error())
				}
				if deleted > 0 {
					log.Printf("snapshot objects deleted from retry queue: count=%d", deleted)
				}
			}
		}
	}()
	triggers <- struct{}{} // Initial build reconciles the region after worker restarts.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				rollouts, evaluateErr := repository.EvaluateCanaries(ctx, now.UTC())
				if evaluateErr != nil {
					log.Printf("snapshot canary evaluation failed: %q", evaluateErr.Error())
					continue
				}
				for _, rollout := range rollouts {
					switch rollout.State {
					case snapshot.RolloutPromoted:
						active, latestErr := repository.Latest(ctx, rollout.Region)
						if latestErr == nil {
							latestErr = snapshot.NotifyUpdated(nc, rollout.Region, active)
						}
						if latestErr != nil {
							log.Printf("snapshot canary promotion notification failed: region=%q version=%d error=%q", rollout.Region, rollout.Version, latestErr.Error())
						} else {
							log.Printf("snapshot canary promoted: region=%q version=%d", rollout.Region, rollout.Version)
						}
					case snapshot.RolloutAborted:
						log.Printf("snapshot canary aborted: region=%q version=%d reason=%q", rollout.Region, rollout.Version, rollout.Reason)
						if rollout.PreviousVersion == 0 {
							continue // No prior good content exists for a first rollout.
						}
						rolledBack, rollbackErr := builder.Rollback(ctx, rollout.Region, rollout.Version)
						if rollbackErr == nil {
							rollbackErr = snapshot.NotifyUpdated(nc, rollout.Region, rolledBack)
						}
						if rollbackErr != nil {
							log.Printf("snapshot canary automatic rollback failed: region=%q version=%d error=%q", rollout.Region, rollout.Version, rollbackErr.Error())
						} else {
							log.Printf("snapshot canary automatically rolled back: region=%q failed_version=%d version=%d", rollout.Region, rollout.Version, rolledBack.Version)
						}
					}
				}
			}
		}
	}()
	go func() {
		err := snapshot.RunDebounced(ctx, triggers, 3*time.Second, func(buildCtx context.Context) error {
			record, buildErr := builder.Build(buildCtx, region)
			if buildErr != nil {
				return buildErr
			}
			if publishErr := snapshot.NotifyUpdated(nc, region, record); publishErr != nil {
				return fmt.Errorf("publish config.updated: %w", publishErr)
			}
			log.Printf("snapshot published: region=%q version=%d checksum=%q", region, record.Version, record.Checksum)
			return nil
		}, func(buildErr error) {
			log.Printf("snapshot build failed; previous active snapshot retained: %q", buildErr.Error())
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("snapshot event loop stopped: %q", err.Error())
		}
	}()

	certFile, keyFile, clientCAPath := os.Getenv("WORKER_TLS_CERT_FILE"), os.Getenv("WORKER_TLS_KEY_FILE"), os.Getenv("EDGE_CLIENT_CA_FILE")
	if certFile == "" || keyFile == "" {
		return errors.New("WORKER_TLS_CERT_FILE and WORKER_TLS_KEY_FILE are required for internal TLS")
	}
	var clientCAPEM []byte
	if clientCAPath != "" {
		clientCAPEM, err = readConfiguredFile(clientCAPath)
		if err != nil {
			return fmt.Errorf("read edge client CA: %w", err)
		}
	}
	caCertificatePath := os.Getenv("EDGE_CA_CERT_FILE")
	if caCertificatePath == "" && len(clientCAPEM) > 0 {
		caCertificatePath = clientCAPath
	}
	var caCertificatePEM []byte
	if caCertificatePath != "" {
		caCertificatePEM, err = readConfiguredFile(caCertificatePath)
		if err != nil {
			return fmt.Errorf("read edge signing CA certificate: %w", err)
		}
	}
	caAuthority, caPEM, err := loadEdgeAuthority(ctx, caCertificatePEM, os.Getenv("EDGE_CA_KEY_FILE"), os.Getenv("APP_ENV"), secrets)
	if err != nil {
		return err
	}
	if len(clientCAPEM) == 0 {
		clientCAPEM = caPEM
	}
	if !bytesEqualCertificates(caPEM, clientCAPEM) {
		return errors.New("EDGE_CA_CERT_FILE and EDGE_CLIENT_CA_FILE must identify the same internal CA")
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(clientCAPEM) {
		return errors.New("EDGE_CLIENT_CA_FILE contains no valid certificates")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /internal/snapshot", snapshot.EdgeHandler{Repository: repository, Objects: objects, Resolver: repository})
	mux.Handle("GET /v1/edges/{edgeID}/secrets", snapshot.EdgeSecretsHandler{Repository: repository, Objects: objects, Secrets: secrets, PublicKeys: builder.PublicKeys})
	fleetService := fleet.Service{Pool: pool.Pool, CA: caAuthority}
	mux.HandleFunc("POST /internal/edges/register", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "secure transport required", http.StatusUpgradeRequired)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var request struct {
			Token string `json:"token"`
			CSR   string `json:"csr"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid registration request", http.StatusBadRequest)
			return
		}
		registration, registerErr := fleetService.Register(r.Context(), request.Token, []byte(request.CSR), caPEM)
		if registerErr != nil {
			if errors.Is(registerErr, fleet.ErrBootstrapRejected) {
				http.Error(w, "bootstrap token rejected", http.StatusUnauthorized)
			} else {
				http.Error(w, "registration rejected", http.StatusBadRequest)
			}
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(edgeRegistrationResponse(registration))
	})
	mux.HandleFunc("POST /internal/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "mTLS client certificate required", http.StatusUnauthorized)
			return
		}
		edgeID, ok := edgeIDFromCertificate(r.TLS.PeerCertificates[0])
		if !ok {
			http.Error(w, "edge identity is invalid", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var heartbeat fleet.Heartbeat
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&heartbeat); err != nil {
			http.Error(w, "invalid heartbeat", http.StatusBadRequest)
			return
		}
		if err := fleetService.Heartbeat(r.Context(), edgeID, r.TLS.PeerCertificates[0].SerialNumber.Text(16), heartbeat); err != nil {
			if errors.Is(err, fleet.ErrEdgeCertificateRejected) {
				http.Error(w, "edge certificate rejected", http.StatusUnauthorized)
			} else {
				http.Error(w, "heartbeat rejected", http.StatusConflict)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /internal/edges/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "mTLS client certificate required", http.StatusUnauthorized)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		edgeID, ok := edgeIDFromCertificate(peer)
		if !ok {
			http.Error(w, "edge identity is invalid", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var request struct {
			CSR string `json:"csr"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid renewal request", http.StatusBadRequest)
			return
		}
		registration, err := fleetService.RenewCertificate(r.Context(), edgeID, peer.SerialNumber.Text(16), []byte(request.CSR), caPEM)
		if err != nil {
			http.Error(w, "certificate renewal rejected", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if err = json.NewEncoder(w).Encode(edgeRegistrationResponse(registration)); err != nil {
			log.Printf("edge certificate renewal response failed")
		}
	})
	workerAddr := env("WORKER_ADDR", "127.0.0.1:8082")
	if err := validateWorkerBind(workerAddr, os.Getenv("WORKER_ALLOW_NETWORK") == "true"); err != nil {
		return err
	}
	server := &http.Server{Addr: workerAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	// A new edge cannot present a client certificate during bootstrap. Registration
	// therefore uses HTTPS plus its one-time token; all post-enrollment routes enforce
	// verified client certificates in their handlers.
	server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: caPool}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		providers := map[string]fleet.DNSProvider{"cloudflare": fleet.ProviderStub{Name: "cloudflare"}, "route53": fleet.ProviderStub{Name: "route53"}}
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				_ = now
				sweepCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				if err := fleetService.SweepHealth(sweepCtx, providers, 90*time.Second, 3, 1); err != nil {
					log.Printf("edge health sweep failed: %q", err.Error())
				}
				cancel()
			}
		}
	}()
	log.Printf("snapshot worker listening with mTLS on %s region=%q", server.Addr, region)
	err = server.ListenAndServeTLS(certFile, keyFile)
	if errors.Is(err, http.ErrServerClosed) {
		return ctx.Err()
	}
	return err
}

func natsURLHasCredentials(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User == nil {
		return false
	}
	password, ok := parsed.User.Password()
	return parsed.User.Username() != "" && ok && password != ""
}

func workerSecretStore(ctx context.Context) (secret.Store, error) {
	dir, keyPath, keyringPath := strings.TrimSpace(os.Getenv("SECRET_STORE_DIR")), strings.TrimSpace(os.Getenv("SECRET_STORE_MASTER_KEY_FILE")), strings.TrimSpace(os.Getenv("SECRET_STORE_MASTER_KEYS_FILE"))
	if dir == "" && keyPath == "" && keyringPath == "" {
		if strings.EqualFold(os.Getenv("APP_ENV"), "production") {
			return nil, errors.New("production requires a durable SecretStore; configure SECRET_STORE_DIR and SECRET_STORE_MASTER_KEY_FILE")
		}
		store := secret.NewMemory()
		if err := importEdgeSecrets(ctx, store, strings.TrimSpace(os.Getenv("EDGE_SECRET_IMPORT_FILE"))); err != nil {
			return nil, err
		}
		return store, nil
	}
	if dir == "" || (keyPath == "") == (keyringPath == "") {
		return nil, errors.New("configure SECRET_STORE_DIR with exactly one of SECRET_STORE_MASTER_KEY_FILE or SECRET_STORE_MASTER_KEYS_FILE")
	}
	if err := requireOutsideRepository(dir); err != nil {
		return nil, err
	}
	activeKeyID, masterKeys, err := readSecretStoreKeys(keyPath, keyringPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, key := range masterKeys {
			clear(key)
		}
	}()
	store, err := secret.NewEncryptedFileStoreWithKeyring(dir, activeKeyID, masterKeys)
	if err != nil {
		return nil, fmt.Errorf("configure encrypted SecretStore: %w", err)
	}
	if err = importEdgeSecrets(ctx, store, strings.TrimSpace(os.Getenv("EDGE_SECRET_IMPORT_FILE"))); err != nil {
		return nil, err
	}
	return store, nil
}

func readSecretStoreKeys(singleKeyPath, keyringPath string) (string, map[string][]byte, error) {
	if singleKeyPath != "" {
		masterKey, err := readPrivateCAKeyFile(singleKeyPath)
		if err != nil {
			return "", nil, fmt.Errorf("read SecretStore master key: %w", err)
		}
		if len(masterKey) != 32 {
			clear(masterKey)
			return "", nil, errors.New("SecretStore master key file must contain exactly 32 raw bytes")
		}
		return "v1", map[string][]byte{"v1": masterKey}, nil
	}
	raw, err := readPrivateCAKeyFile(keyringPath)
	if err != nil {
		return "", nil, fmt.Errorf("read SecretStore master keyring: %w", err)
	}
	defer clear(raw)
	if len(raw) > 64<<10 {
		return "", nil, errors.New("SecretStore master keyring exceeds 64 KiB")
	}
	var encoded struct {
		Active string            `json:"active_key_id"`
		Keys   map[string]string `json:"keys"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&encoded); err != nil || encoded.Active == "" || len(encoded.Keys) == 0 || len(encoded.Keys) > 8 {
		return "", nil, errors.New("SecretStore master keyring file is invalid")
	}
	keys := make(map[string][]byte, len(encoded.Keys))
	for keyID, value := range encoded.Keys {
		key, decodeErr := base64.StdEncoding.DecodeString(value)
		if decodeErr != nil || len(key) != 32 {
			clear(key)
			for _, previous := range keys {
				clear(previous)
			}
			return "", nil, errors.New("SecretStore master keyring contains an invalid key")
		}
		keys[keyID] = key
	}
	if _, ok := keys[encoded.Active]; !ok {
		for _, key := range keys {
			clear(key)
		}
		return "", nil, errors.New("SecretStore active key id is not present in keyring")
	}
	return encoded.Active, keys, nil
}

func loadOrProvisionSigningKey(ctx context.Context, store secret.Store, keyID string, initial ed25519.PrivateKey) (ed25519.PrivateKey, error) {
	if keyID == "" || store == nil {
		return nil, errors.New("snapshot signing key store and kid are required")
	}
	ref := "snapshot-signing/" + keyID
	stored, err := store.Get(ctx, ref)
	if err == nil {
		defer clear(stored)
		if len(stored) != ed25519.PrivateKeySize {
			return nil, errors.New("stored snapshot signing key has invalid length")
		}
		return append(ed25519.PrivateKey(nil), stored...), nil
	}
	if !errors.Is(err, secret.ErrNotFound) {
		return nil, errors.New("load snapshot signing key from SecretStore")
	}
	if len(initial) != ed25519.PrivateKeySize {
		return nil, errors.New("snapshot signing key is absent from SecretStore; provide SNAPSHOT_SIGNING_PRIVATE_KEY_FILE once for initialization")
	}
	private := append(ed25519.PrivateKey(nil), initial...)
	if err = store.Put(ctx, ref, private); err != nil {
		clear(private)
		return nil, errors.New("persist snapshot signing key in SecretStore")
	}
	return private, nil
}

func readInitialSnapshotSigningKey(path string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := readPrivateCAKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("read protected initial snapshot signing key: %w", err)
	}
	defer clear(raw)
	key, err := privateKey(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, errors.New("initial snapshot signing key file must contain a base64 encoded Ed25519 private key")
	}
	return key, nil
}

func importEdgeSecrets(ctx context.Context, store secret.Store, path string) error {
	if path == "" {
		return nil
	}
	raw, err := readPrivateCAKeyFile(path)
	if err != nil {
		return fmt.Errorf("read protected edge secret import file: %w", err)
	}
	defer clear(raw)
	if len(raw) > 1<<20 {
		return errors.New("edge secret import file exceeds 1 MiB")
	}
	var values map[string]string
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&values); err != nil || len(values) > 2048 {
		return errors.New("edge secret import file is invalid")
	}
	for ref, encoded := range values {
		if ref == "" || len(ref) > 128 {
			return errors.New("edge secret import reference is invalid")
		}
		value, decodeErr := base64.StdEncoding.DecodeString(encoded)
		if decodeErr != nil || len(value) == 0 || len(value) > 64<<10 {
			clear(value)
			return errors.New("edge secret import value is invalid")
		}
		putErr := store.Put(ctx, "edge-secret/"+ref, value)
		clear(value)
		if putErr != nil {
			return errors.New("persist edge secret in SecretStore")
		}
	}
	return nil
}

func requireOutsideRepository(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return errors.New("resolve SecretStore path")
	}
	// #nosec G703 -- operator-configured path is canonicalized and checked against the repository before secrets are stored.
	if err = os.MkdirAll(absolute, 0700); err != nil {
		return errors.New("create SecretStore directory")
	}
	absolute, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return errors.New("resolve SecretStore directory")
	}
	if root := repositoryRoot(); root != "" {
		root, rootErr := filepath.EvalSymlinks(root)
		if rootErr == nil {
			relative, relErr := filepath.Rel(root, absolute)
			if relErr == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))) {
				return errors.New("SecretStore directory must be outside the repository")
			}
		}
	}
	return nil
}

func snapshotObjectsFromEnv(ctx context.Context) (snapshot.Objects, error) {
	switch env("SNAPSHOT_OBJECTS_BACKEND", "file") {
	case "file":
		return snapshot.FileObjects{Root: env("SNAPSHOT_OBJECTS_DIR", "var/snapshots")}, nil
	case "s3":
		allowHTTP := strings.EqualFold(os.Getenv("SNAPSHOT_S3_ALLOW_INSECURE_HTTP"), "true")
		if allowHTTP && !strings.EqualFold(os.Getenv("APP_ENV"), "development") && !strings.EqualFold(os.Getenv("APP_ENV"), "test") {
			return nil, errors.New("insecure snapshot S3 HTTP override is allowed only in development/test")
		}
		store, err := snapshot.NewS3Objects(ctx,
			env("SNAPSHOT_S3_ENDPOINT", ""),
			env("SNAPSHOT_S3_REGION", "us-east-1"),
			env("SNAPSHOT_S3_BUCKET", "waf-snapshots"),
			os.Getenv("S3_ACCESS_KEY"), os.Getenv("S3_SECRET_KEY"), allowHTTP)
		if err != nil {
			return nil, fmt.Errorf("configure snapshot S3 object store: %w", err)
		}
		return store, nil
	default:
		return nil, errors.New("SNAPSHOT_OBJECTS_BACKEND must be file or s3")
	}
}

func validateWorkerBind(addr string, allowNetwork bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid WORKER_ADDR: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if !allowNetwork {
		return errors.New("non-loopback WORKER_ADDR requires WORKER_ALLOW_NETWORK=true; TLS is mandatory")
	}
	return nil
}

type edgeRegistrationWire struct {
	EdgeID         string    `json:"edge_id"`
	Region         string    `json:"region"`
	CertificatePEM string    `json:"certificate_pem"`
	CAPEM          string    `json:"ca_pem"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func edgeRegistrationResponse(registration fleet.Registration) edgeRegistrationWire {
	return edgeRegistrationWire{
		EdgeID: registration.EdgeID.String(), Region: registration.Region,
		CertificatePEM: registration.Certificate, CAPEM: registration.CACertificate,
		ExpiresAt: registration.ExpiresAt,
	}
}

func edgeIDFromCertificate(cert *x509.Certificate) (uuid.UUID, bool) {
	if cert == nil {
		return uuid.Nil, false
	}
	for _, identity := range cert.URIs {
		if identity == nil || identity.Scheme != "spiffe" || identity.Host != "waf" {
			continue
		}
		parsed, err := url.Parse(identity.String())
		if err != nil {
			continue
		}
		const prefix = "/edge/"
		if len(parsed.Path) <= len(prefix) || parsed.Path[:len(prefix)] != prefix {
			continue
		}
		id, err := uuid.Parse(parsed.Path[len(prefix):])
		if err == nil && cert.Subject.CommonName == id.String() {
			return id, true
		}
	}
	return uuid.Nil, false
}

func loadEdgeAuthority(ctx context.Context, certificatePEM []byte, keyFile, appEnv string, store secret.Store) (*fleet.Authority, []byte, error) {
	if store == nil {
		return nil, nil, errors.New("edge CA SecretStore is required")
	}
	var privatePEM []byte
	var err error
	if keyFile == "" {
		if strings.EqualFold(appEnv, "production") || len(certificatePEM) != 0 {
			return nil, nil, errors.New("configured edge CA certificate requires EDGE_CA_KEY_FILE")
		}
		certificatePEM, privatePEM, err = fleet.NewDevelopmentAuthorityPEM(time.Now())
	} else {
		if len(certificatePEM) == 0 {
			return nil, nil, errors.New("EDGE_CA_CERT_FILE is required with EDGE_CA_KEY_FILE")
		}
		privatePEM, err = readPrivateCAKeyFile(keyFile)
	}
	if err != nil {
		return nil, nil, err
	}
	defer clear(privatePEM)
	const secretName = "edge-ca/private-key"
	if err = store.Put(ctx, secretName, privatePEM); err != nil {
		return nil, nil, errors.New("store edge CA private key")
	}
	storedPEM, err := store.Get(ctx, secretName)
	if err != nil {
		return nil, nil, errors.New("load edge CA private key from SecretStore")
	}
	defer clear(storedPEM)
	authority, err := fleet.NewAuthorityFromPEM(certificatePEM, storedPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("load edge CA from SecretStore: %w", err)
	}
	return authority, append([]byte(nil), certificatePEM...), nil
}

func readPrivateCAKeyFile(path string) ([]byte, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("resolve edge CA key path")
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, errors.New("resolve edge CA key file")
	}
	if root := repositoryRoot(); root != "" {
		root, err = filepath.EvalSymlinks(root)
		if err == nil {
			relative, relErr := filepath.Rel(root, resolved)
			if relErr == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))) {
				return nil, errors.New("edge CA private key file must be outside the repository")
			}
		}
	}
	rootDir, err := os.OpenRoot(filepath.Dir(resolved))
	if err != nil {
		return nil, errors.New("open edge CA key directory")
	}
	defer func() { _ = rootDir.Close() }()
	base := filepath.Base(resolved)
	info, err := rootDir.Stat(base)
	if err != nil {
		return nil, errors.New("read edge CA key file metadata")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("edge CA key path must be a regular file")
	}
	permissions := info.Mode().Perm()
	if runtime.GOOS != "windows" && permissions != 0o400 && permissions != 0o600 {
		return nil, errors.New("edge CA private key file must have mode 0600 or stricter")
	}
	return rootDir.ReadFile(base)
}

func repositoryRoot() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	for directory := cwd; ; directory = filepath.Dir(directory) {
		if _, err := os.Stat(filepath.Join(directory, ".git")); err == nil {
			return directory
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return ""
		}
	}
}

func bytesEqualCertificates(a, b []byte) bool {
	blockA, _ := pem.Decode(a)
	blockB, _ := pem.Decode(b)
	if blockA == nil || blockB == nil || blockA.Type != "CERTIFICATE" || blockB.Type != "CERTIFICATE" {
		return false
	}
	certA, errA := x509.ParseCertificate(blockA.Bytes)
	certB, errB := x509.ParseCertificate(blockB.Bytes)
	return errA == nil && errB == nil && bytes.Equal(certA.Raw, certB.Raw)
}

func readConfiguredFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("configured file path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(absolute))
}

func privateKey(encoded string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(encoded) == "" {
		return nil, errors.New("snapshot signing key input is required")
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, errors.New("snapshot signing key must be base64 encoded")
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("snapshot signing key has invalid length")
	}
	return ed25519.PrivateKey(raw), nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
