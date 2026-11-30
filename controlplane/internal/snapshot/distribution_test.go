package snapshot

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"testing"
)

type selectorTestRepository struct {
	latest Record
	canary Record
	edgeID string
	region string
}

func (r selectorTestRepository) LoadRegion(context.Context, string) ([]Candidate, error) {
	return nil, nil
}
func (r selectorTestRepository) Latest(context.Context, string) (Record, error)  { return r.latest, nil }
func (r selectorTestRepository) Reserve(context.Context, string) (uint64, error) { return 0, nil }
func (r selectorTestRepository) Publish(context.Context, string, Record) ([]string, error) {
	return nil, nil
}
func (r selectorTestRepository) Fail(context.Context, string, uint64) error { return nil }
func (r selectorTestRepository) LatestForEdge(_ context.Context, edge, region string) (Record, error) {
	if edge != r.edgeID || region != r.region {
		return Record{}, errors.New("edge selector received wrong identity")
	}
	return r.canary, nil
}

type selectorTestObjects map[string][]byte

func (o selectorTestObjects) Get(_ context.Context, key string) ([]byte, error) { return o[key], nil }
func (selectorTestObjects) Put(context.Context, string, []byte) error           { return nil }
func (selectorTestObjects) Delete(context.Context, string) error                { return nil }

type selectorTestResolver struct{ edge, region string }

func (r selectorTestResolver) ResolveEdge(context.Context, *x509.Certificate) (string, string, error) {
	return r.edge, r.region, nil
}

func TestEdgeHandlerUsesPerEdgeCanarySelector(t *testing.T) {
	const edgeID, region = "edge-123", "west-1"
	repo := selectorTestRepository{edgeID: edgeID, region: region, latest: Record{Version: 4, Checksum: "stable", ObjectKey: "stable"}, canary: Record{Version: 5, Checksum: "candidate", ObjectKey: "candidate"}}
	objects := selectorTestObjects{"stable": []byte("stable snapshot"), "candidate": []byte("candidate snapshot")}
	cert := &x509.Certificate{}
	cert.Subject.CommonName = edgeID
	request := httptest.NewRequest("GET", "/internal/snapshot?edge_id="+edgeID, nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	response := httptest.NewRecorder()
	(EdgeHandler{Repository: repo, Objects: objects, Resolver: selectorTestResolver{edge: edgeID, region: region}}).ServeHTTP(response, request)
	if response.Code != 200 || response.Body.String() != "candidate snapshot" {
		t.Fatalf("response=%d %q, want canary candidate", response.Code, response.Body.String())
	}
}

var _ Repository = selectorTestRepository{}
