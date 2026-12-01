package cache

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxObjectBytes = 1 << 20
const maxEntries = 10000

type entry struct {
	key, site, path string
	tags            []string
	header          http.Header
	status          int
	body            []byte
	stored, expires time.Time
	maxAge          time.Duration
	vary            []string
	varyValues      http.Header
}
type flight struct {
	done    chan struct{}
	waiters int
}
type Store struct {
	mu              sync.Mutex
	items           map[string]*list.Element
	byBase          map[string]map[string]struct{}
	lru             *list.List
	flights         map[string]*flight
	bytes, maxBytes int64
	now             func() time.Time
}

func New(maxBytes int64) *Store {
	if maxBytes < maxObjectBytes {
		maxBytes = maxObjectBytes
	}
	return &Store{items: map[string]*list.Element{}, byBase: map[string]map[string]struct{}{}, lru: list.New(), flights: map[string]*flight{}, maxBytes: maxBytes, now: time.Now}
}

// Serve either replays a safe cached response or coalesces concurrent misses.
// Origin must write a complete response to w.
func (s *Store) Serve(w http.ResponseWriter, r *http.Request, siteID, plan string, origin func(http.ResponseWriter)) {
	if !eligibleRequest(r) || planBytes(plan) == 0 {
		w.Header().Set("X-Cache", "BYPASS")
		origin(w)
		return
	}
	base := cacheBase(r, siteID)
	if e, ok := s.lookup(base, r); ok {
		replay(w, r, e, "HIT")
		return
	}
	w.Header().Set("X-Cache", "MISS")
	var f *flight
	for {
		s.mu.Lock()
		f = s.flights[base]
		if f == nil {
			f = &flight{done: make(chan struct{})}
			s.flights[base] = f
			s.mu.Unlock()
			break
		}
		f.waiters++
		done := f.done
		s.mu.Unlock()
		select {
		case <-done:
			if e, ok := s.lookup(base, r); ok {
				replay(w, r, e, "HIT")
				return
			}
		case <-r.Context().Done():
			http.Error(w, "request canceled", http.StatusRequestTimeout)
			return
		}
	}
	defer func() { s.mu.Lock(); delete(s.flights, base); close(f.done); s.mu.Unlock() }()
	cw := newCapture(w)
	origin(cw)
	resp := cw.response()
	if ttl, ok := freshness(resp.header); ok && cacheableResponse(r, resp) && !resp.overflow && int64(len(resp.body)) <= maxObjectBytes {
		s.store(base, r, siteID, resp, ttl, planBytes(plan))
	}
}

type response struct {
	header   http.Header
	status   int
	body     []byte
	overflow bool
}
type capture struct {
	dst      http.ResponseWriter
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func newCapture(w http.ResponseWriter) *capture { return &capture{dst: w, header: make(http.Header)} }
func (c *capture) Header() http.Header          { return c.header }
func (c *capture) WriteHeader(code int) {
	if c.status != 0 {
		return
	}
	c.status = code
	c.dst.Header().Set("X-Cache", "MISS")
	copyHeader(c.dst.Header(), c.header)
	c.dst.WriteHeader(code)
}
func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.WriteHeader(http.StatusOK)
	}
	if c.body.Len()+len(p) <= maxObjectBytes {
		_, _ = c.body.Write(p)
	} else {
		c.overflow = true
	}
	return c.dst.Write(p)
}
func (c *capture) response() response {
	if c.status == 0 {
		c.WriteHeader(http.StatusOK)
	}
	return response{header: c.header, status: c.status, body: append([]byte(nil), c.body.Bytes()...), overflow: c.overflow}
}
func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		dst.Del(k)
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func eligibleRequest(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get("Range") == "" && r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" && !hasDirective(r.Header.Get("Cache-Control"), "no-store") && !hasDirective(r.Header.Get("Cache-Control"), "private")
}
func cacheableResponse(r *http.Request, v response) bool {
	if r.Header.Get("Range") != "" || v.header.Get("Set-Cookie") != "" || hasDirective(v.header.Get("Cache-Control"), "no-store") || hasDirective(v.header.Get("Cache-Control"), "private") || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		return false
	}
	switch v.status {
	case 200, 301, 404:
	default:
		return false
	}
	return v.header.Get("Vary") != "*"
}
func hasDirective(value, want string) bool {
	for _, d := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(strings.SplitN(d, "=", 2)[0]), want) {
			return true
		}
	}
	return false
}
func freshness(h http.Header) (time.Duration, bool) {
	for _, d := range strings.Split(h.Get("Cache-Control"), ",") {
		p := strings.SplitN(strings.TrimSpace(d), "=", 2)
		if len(p) == 2 && (strings.EqualFold(p[0], "s-maxage") || strings.EqualFold(p[0], "max-age")) {
			n, err := time.ParseDuration(p[1] + "s")
			if err == nil && n > 0 {
				if n < time.Second {
					n = time.Second
				}
				if n > time.Hour {
					n = time.Hour
				}
				return n, true
			}
		}
	}
	return 0, false
}
func cacheBase(r *http.Request, site string) string {
	u := *r.URL
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(strings.ToLower(k), "utm_") {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	scheme := "http"
	if r.URL.Scheme != "" {
		scheme = r.URL.Scheme
	} else if r.TLS != nil {
		scheme = "https"
	}
	sum := sha256.Sum256([]byte(site + "\x00" + r.Method + "\x00" + scheme + "\x00" + strings.ToLower(r.Host) + "\x00" + u.EscapedPath() + "?" + u.RawQuery))
	return hex.EncodeToString(sum[:])
}
func varyNames(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Vary") {
		for _, n := range strings.Split(v, ",") {
			n = http.CanonicalHeaderKey(strings.TrimSpace(n))
			if n != "" && n != "*" {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return compact(out)
}
func compact(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, v := range in[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
func entryID(base string, names []string, h http.Header) string {
	var b strings.Builder
	b.WriteString(base)
	for _, n := range names {
		b.WriteByte(0)
		b.WriteString(n)
		for _, v := range h.Values(n) {
			b.WriteByte(0)
			b.WriteString(v)
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}
func (s *Store) lookup(base string, r *http.Request) (entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.byBase[base] {
		el := s.items[id]
		if el == nil {
			continue
		}
		e := el.Value.(entry)
		if !s.now().Before(e.expires) {
			s.removeLocked(id, el, e)
			continue
		}
		if matchesVary(e, r) {
			s.lru.MoveToFront(el)
			return e, true
		}
	}
	return entry{}, false
}
func (s *Store) removeLocked(id string, el *list.Element, e entry) {
	delete(s.items, id)
	delete(s.byBase[e.key], id)
	if len(s.byBase[e.key]) == 0 {
		delete(s.byBase, e.key)
	}
	s.bytes -= int64(len(e.body))
	s.lru.Remove(el)
}
func matchesVary(e entry, r *http.Request) bool {
	for _, n := range e.vary {
		a, b := e.varyValues.Values(n), r.Header.Values(n)
		if strings.Join(a, "\x00") != strings.Join(b, "\x00") {
			return false
		}
	}
	return true
}
func (s *Store) store(base string, r *http.Request, site string, v response, ttl time.Duration, cap int64) {
	vary := varyNames(v.header)
	if len(vary) > 16 {
		return
	}
	vv := make(http.Header)
	for _, n := range vary {
		if strings.EqualFold(n, "Authorization") || strings.EqualFold(n, "Cookie") {
			return
		}
		vv[n] = append([]string(nil), r.Header.Values(n)...)
	}
	e := entry{key: base, site: site, path: r.URL.Path, tags: strings.Fields(strings.ReplaceAll(v.header.Get("Cache-Tag"), ",", " ")), header: v.header.Clone(), status: v.status, body: v.body, stored: s.now(), expires: s.now().Add(ttl), maxAge: ttl, vary: vary, varyValues: vv}
	id := entryID(base, vary, vv)
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.items[id]; old != nil {
		s.removeLocked(id, old, old.Value.(entry))
	}
	if int64(len(e.body)) > cap {
		return
	}
	el := s.lru.PushFront(e)
	s.items[id] = el
	if s.byBase[base] == nil {
		s.byBase[base] = map[string]struct{}{}
	}
	s.byBase[base][id] = struct{}{}
	s.bytes += int64(len(e.body))
	for siteBytes(s.lru, site) > cap {
		if !s.evictOldestSiteLocked(site) {
			break
		}
	}
	for s.bytes > s.maxBytes || len(s.items) > maxEntries {
		last := s.lru.Back()
		if last == nil {
			break
		}
		old := last.Value.(entry)
		s.removeLocked(entryID(old.key, old.vary, old.varyValues), last, old)
	}
}
func (s *Store) evictOldestSiteLocked(site string) bool {
	for el := s.lru.Back(); el != nil; el = el.Prev() {
		e := el.Value.(entry)
		if e.site == site {
			s.removeLocked(entryID(e.key, e.vary, e.varyValues), el, e)
			return true
		}
	}
	return false
}
func siteBytes(l *list.List, site string) int64 {
	var n int64
	for el := l.Front(); el != nil; el = el.Next() {
		e := el.Value.(entry)
		if e.site == site {
			n += int64(len(e.body))
		}
	}
	return n
}
func replay(w http.ResponseWriter, r *http.Request, e entry, hit string) {
	copyHeader(w.Header(), e.header)
	w.Header().Set("X-Cache", hit)
	w.Header().Set("Age", strconvSeconds(time.Since(e.stored)))
	status := e.status
	if r.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(e.body)
}
func strconvSeconds(d time.Duration) string { return strconv.Itoa(max(0, int(d.Seconds()))) }
func planBytes(plan string) int64 {
	switch strings.ToLower(plan) {
	case "pro":
		return 32 << 20
	case "business":
		return 128 << 20
	case "enterprise":
		return 512 << 20
	default:
		return 0
	}
}

func (s *Store) PurgeURL(site, rawURL string) int {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0
	}
	return s.purge(site, func(e entry) bool { return e.path == u.Path })
}
func (s *Store) PurgePrefix(site, prefix string) int {
	return s.purge(site, func(e entry) bool { return strings.HasPrefix(e.path, prefix) })
}
func (s *Store) PurgeTag(site, tag string) int {
	return s.purge(site, func(e entry) bool {
		for _, t := range e.tags {
			if t == tag {
				return true
			}
		}
		return false
	})
}
func (s *Store) PurgeSite(site string) int { return s.purge(site, func(entry) bool { return true }) }
func (s *Store) purge(site string, match func(entry) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for el := s.lru.Front(); el != nil; {
		next := el.Next()
		e := el.Value.(entry)
		if e.site == site && match(e) {
			s.removeLocked(entryID(e.key, e.vary, e.varyValues), el, e)
			n++
		}
		el = next
	}
	return n
}
