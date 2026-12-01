package cache

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func request(method, raw string) *http.Request {
	r := httptest.NewRequest(method, raw, nil)
	r.Host = "example.test"
	return r
}

func TestCacheHitSiteIsolationVaryAndPurge(t *testing.T) {
	s := New(2 << 20)
	var calls atomic.Int32
	serve := func(site, language string) *httptest.ResponseRecorder {
		r := request(http.MethodGet, "http://example.test/catalog?b=2&utm_source=mail&a=1")
		r.Header.Set("Accept-Language", language)
		w := httptest.NewRecorder()
		s.Serve(w, r, site, "pro", func(out http.ResponseWriter) {
			calls.Add(1)
			out.Header().Set("Cache-Control", "public, max-age=60")
			out.Header().Set("Vary", "Accept-Language")
			out.Header().Set("Cache-Tag", "catalog")
			_, _ = fmt.Fprintf(out, "language=%s", language)
		})
		return w
	}
	first := serve("site-a", "en")
	if first.Header().Get("X-Cache") != "MISS" || first.Body.String() != "language=en" {
		t.Fatalf("first: %v %q", first.Header(), first.Body.String())
	}
	second := serve("site-a", "en")
	if second.Header().Get("X-Cache") != "HIT" || second.Body.String() != first.Body.String() {
		t.Fatalf("second: %v %q", second.Header(), second.Body.String())
	}
	translated := serve("site-a", "vi")
	if translated.Header().Get("X-Cache") != "MISS" || translated.Body.String() != "language=vi" {
		t.Fatalf("vary: %v %q", translated.Header(), translated.Body.String())
	}
	otherSite := serve("site-b", "en")
	if otherSite.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("cross-site response hit: %v", otherSite.Header())
	}
	if got := s.PurgeTag("site-a", "catalog"); got != 2 {
		t.Fatalf("purged entries=%d, want 2", got)
	}
	if got := serve("site-a", "en").Header().Get("X-Cache"); got != "MISS" {
		t.Fatalf("after purge X-Cache=%q", got)
	}
}

func TestCacheDoesNotStoreSensitiveOrUncacheableResponses(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		method                        string
		requestHeader, responseHeader string
		status                        int
	}{
		{"set-cookie", http.MethodGet, "", "Set-Cookie", 200},
		{"private", http.MethodGet, "", "Cache-Control", 200},
		{"auth", http.MethodGet, "Authorization", "", 200},
		{"range", http.MethodGet, "Range", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(1 << 20)
			var calls atomic.Int32
			serve := func() *httptest.ResponseRecorder {
				r := request(tc.method, "http://example.test/file")
				if tc.requestHeader != "" {
					r.Header.Set(tc.requestHeader, "x")
				}
				w := httptest.NewRecorder()
				s.Serve(w, r, "site", "pro", func(origin http.ResponseWriter) {
					calls.Add(1)
					origin.Header().Set("Cache-Control", "max-age=60")
					if tc.responseHeader == "Set-Cookie" {
						origin.Header().Set("Set-Cookie", "session=secret")
					}
					if tc.responseHeader == "Cache-Control" {
						origin.Header().Set("Cache-Control", "private, max-age=60")
					}
					origin.WriteHeader(tc.status)
					_, _ = origin.Write([]byte("body"))
				})
				return w
			}
			serve()
			serve()
			if calls.Load() != 2 {
				t.Fatalf("origin calls=%d, want 2", calls.Load())
			}
		})
	}
}

func TestCacheCoalescesConcurrentMisses(t *testing.T) {
	s := New(1 << 20)
	var calls atomic.Int32
	started := make(chan struct{})
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := request(http.MethodGet, "http://example.test/shared")
			w := httptest.NewRecorder()
			s.Serve(w, r, "site", "pro", func(origin http.ResponseWriter) {
				if calls.Add(1) == 1 {
					close(started)
				}
				<-start
				origin.Header().Set("Cache-Control", "max-age=30")
				_, _ = origin.Write([]byte("shared"))
			})
		}()
	}
	<-started
	base := cacheBase(request(http.MethodGet, "http://example.test/shared"), "site")
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		f := s.flights[base]
		waiters := 0
		if f != nil {
			waiters = f.waiters
		}
		s.mu.Unlock()
		if waiters == 15 {
			break
		}
		if time.Now().After(deadline) {
			close(start)
			wg.Wait()
			t.Fatalf("singleflight waiters=%d, want 15", waiters)
		}
		time.Sleep(time.Millisecond)
	}
	close(start)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("origin calls=%d, want 1", calls.Load())
	}
}

func TestCacheNormalizesTrackingQueryAndKeepsHeadSeparate(t *testing.T) {
	s := New(1 << 20)
	var calls atomic.Int32
	origin := func(w http.ResponseWriter) {
		calls.Add(1)
		w.Header().Set("Cache-Control", "max-age=30")
		w.Header().Set("Content-Length", "4")
		_, _ = w.Write([]byte("body"))
	}
	get1 := request(http.MethodGet, "http://example.test/item?z=2&utm_campaign=x&a=1")
	get2 := request(http.MethodGet, "http://example.test/item?a=1&z=2&utm_source=y")
	for i, r := range []*http.Request{get1, get2} {
		w := httptest.NewRecorder()
		s.Serve(w, r, "site", "pro", origin)
		want := "MISS"
		if i == 1 {
			want = "HIT"
		}
		if w.Header().Get("X-Cache") != want {
			t.Fatalf("GET %d X-Cache=%q want %q", i, w.Header().Get("X-Cache"), want)
		}
	}
	head := request(http.MethodHead, "http://example.test/item?a=1&z=2")
	headResponse := httptest.NewRecorder()
	s.Serve(headResponse, head, "site", "pro", origin)
	if headResponse.Header().Get("X-Cache") != "MISS" || headResponse.Header().Get("Content-Length") != "4" {
		t.Fatalf("HEAD response headers=%v", headResponse.Header())
	}
	headResponse = httptest.NewRecorder()
	s.Serve(headResponse, head, "site", "pro", origin)
	if headResponse.Header().Get("X-Cache") != "HIT" || headResponse.Header().Get("Content-Length") != "4" {
		t.Fatalf("cached HEAD response headers=%v", headResponse.Header())
	}
	if calls.Load() != 2 {
		t.Fatalf("origin calls=%d want 2", calls.Load())
	}
}

func TestCacheFreshnessBounds(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"max-age=0", 0},
		{"max-age=0.1", time.Second},
		{"s-maxage=7200", time.Hour},
	} {
		ttl, ok := freshness(http.Header{"Cache-Control": []string{tc.value}})
		if tc.want == 0 {
			if ok {
				t.Fatalf("freshness(%q)=%s, want not cacheable", tc.value, ttl)
			}
			continue
		}
		if !ok || ttl != tc.want {
			t.Fatalf("freshness(%q)=(%s,%v), want %s", tc.value, ttl, ok, tc.want)
		}
	}
}
