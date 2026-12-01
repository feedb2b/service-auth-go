package authn_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/feedb2b/service-auth-go/authn"
	"github.com/feedb2b/service-auth-go/authtest"
	"github.com/feedb2b/service-auth-go/internal/core"
)

const issuer = "urn:feedb2b:auth:test"

type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.Write(p) }
func (l *logs) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.String() }

func logger(l *logs) *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func reason(_ *authn.Principal, err error) string {
	var e *authn.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	if err != nil {
		return err.Error()
	}
	return "accepted"
}

func TestConfigErrors(t *testing.T) {
	ctx := context.Background()
	for name, cfg := range map[string]authn.Config{
		"missing":         {Env: "local"},
		"file in cluster": {Env: "playground", JWTIssuer: issuer, JWKSURL: "./keys/jwks.json"},
		"file:// cluster": {Env: "playground", JWTIssuer: issuer, JWKSURL: "file:///abs/jwks.json"},
		"other scheme":    {Env: "local", JWTIssuer: issuer, JWKSURL: "ftp://x/jwks.json"},
		"bad audience":    {Env: "local", JWTIssuer: issuer, JWKSURL: "./x", Audiences: []string{"other"}},
		"empty audiences": {Env: "local", JWTIssuer: issuer, JWKSURL: "./x", Audiences: []string{}},
	} {
		if _, err := authn.New(ctx, cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBrokenKeyFileStopsStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jwks.json")
	_, err := authn.New(context.Background(), authn.Config{Env: "local", JWTIssuer: issuer, JWKSURL: path})
	if err == nil || !strings.Contains(err.Error(), "key file") {
		t.Fatalf("missing file: %v", err)
	}
	_ = os.WriteFile(path, []byte(`{}`), 0o600)
	_, err = authn.New(context.Background(), authn.Config{Env: "local", JWTIssuer: issuer, JWKSURL: path})
	if err == nil || !strings.Contains(err.Error(), `no "keys" array`) {
		t.Fatalf("no keys: %v", err)
	}
}

func TestFileReReadOnUnknownKid(t *testing.T) {
	a1 := authtest.NewSigner(issuer, "kid-a")
	b := authtest.NewSigner(issuer, "kid-b")
	path := filepath.Join(t.TempDir(), "jwks.json")
	_ = os.WriteFile(path, a1.JWKS(), 0o600)
	a, err := authn.New(context.Background(), authn.Config{Env: "local", JWTIssuer: issuer, JWKSURL: path, Logger: logger(&logs{})})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	if _, err := a.VerifyToken(a1.Sign(authtest.User(1, 1, "client"))); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(path, b.JWKS(), 0o600) // rotation: replace the file, no restart
	if _, err := a.VerifyToken(b.Sign(authtest.User(1, 1, "client"))); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if got := reason(a.VerifyToken(a1.Sign(authtest.User(1, 1, "client")))); got != authn.ReasonUnknownKid {
		t.Fatalf("old key: %s", got)
	}
}

// jwksServer serves a sequence of documents (status 0 = 503).
type jwksServer struct {
	mu    sync.Mutex
	docs  [][]byte
	calls atomic.Int32
	srv   *httptest.Server
}

func newJWKSServer(t *testing.T, docs ...[]byte) *jwksServer {
	j := &jwksServer{docs: docs}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.calls.Add(1)
		j.mu.Lock()
		doc := j.docs[0]
		if len(j.docs) > 1 {
			j.docs = j.docs[1:]
		}
		j.mu.Unlock()
		if doc == nil {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write(doc)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *jwksServer) set(docs ...[]byte) { j.mu.Lock(); j.docs = docs; j.mu.Unlock() }

func remote(t *testing.T, j *jwksServer, l *logs, refresh *int) (*authn.Authenticator, *core.FakeClock) {
	clock := core.NewFakeClock(time.Now())
	a, err := authn.New(context.Background(), authn.Config{
		Env: "playground", JWTIssuer: issuer, JWKSURL: j.srv.URL, JWKSRefreshSeconds: refresh, Logger: logger(l),
	}, authn.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Stop)
	return a, clock
}

func TestRemoteStartsAnywayThenLoads(t *testing.T) {
	s := authtest.NewSigner(issuer, "kid-a")
	j := newJWKSServer(t, nil, s.JWKS())
	l := &logs{}
	a, clock := remote(t, j, l, nil)
	if !strings.Contains(l.String(), "Starting anyway") {
		t.Fatal("startup failure not logged")
	}
	if got := reason(a.VerifyToken(s.Sign(authtest.User(1, 1, "client")))); got != authn.ReasonNoKeys {
		t.Fatalf("before load: %s", got)
	}
	if p, _ := a.VerifyRequest(http.Header{}); p != nil {
		t.Fatal("no-token request should be anonymous")
	}
	clock.WaitPending(1)
	clock.Advance(2 * time.Second) // first retry waits 1 s × jitter 0.5–1.5
	waitFor(t, func() bool { return strings.Contains(l.String(), "JWKS loaded after 1 retries") })
	if _, err := a.VerifyToken(s.Sign(authtest.User(1, 1, "client"))); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshReplacesSetAndKeepsLastGood(t *testing.T) {
	sa := authtest.NewSigner(issuer, "kid-a")
	sb := authtest.NewSigner(issuer, "kid-b")
	j := newJWKSServer(t, sa.JWKS())
	l := &logs{}
	refresh := 300
	a, clock := remote(t, j, l, &refresh)

	j.set(nil, sa.JWKS()) // refresh fails, then recovers
	clock.Advance(300 * time.Second)
	waitFor(t, func() bool { return strings.Contains(l.String(), "keeping the last good keys") })
	if _, err := a.VerifyToken(sa.Sign(authtest.User(1, 1, "client"))); err != nil {
		t.Fatalf("last good keys dropped: %v", err)
	}
	clock.WaitPending(1) // the retry sleep (the refresh timer is re-armed only after recovery)
	clock.Advance(2 * time.Second)
	waitFor(t, func() bool { return strings.Contains(l.String(), "JWKS refresh recovered") })

	j.set(sb.JWKS())
	clock.WaitPending(1)
	clock.Advance(300 * time.Second)
	waitFor(t, func() bool { return reason(a.VerifyToken(sb.Sign(authtest.User(1, 1, "client")))) == "accepted" })
	if got := reason(a.VerifyToken(sa.Sign(authtest.User(1, 1, "client")))); got != authn.ReasonUnknownKid {
		t.Fatalf("removed key still accepted: %s", got)
	}
}

func TestUnknownKidCooldown(t *testing.T) {
	sa := authtest.NewSigner(issuer, "kid-a")
	sb := authtest.NewSigner(issuer, "kid-b")
	j := newJWKSServer(t, sa.JWKS())
	a, clock := remote(t, j, &logs{}, nil)
	j.set(sb.JWKS())
	if got := reason(a.VerifyToken(sb.Sign(authtest.User(1, 1, "client")))); got != authn.ReasonUnknownKid {
		t.Fatalf("within cooldown: %s", got)
	}
	if j.calls.Load() != 1 {
		t.Fatalf("refetched within cooldown: %d", j.calls.Load())
	}
	clock.Advance(30 * time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.VerifyToken(sb.Sign(authtest.User(1, 1, "client"))); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if c := j.calls.Load(); c != 2 {
		t.Fatalf("concurrent unknown kids should share one fetch: %d calls", c)
	}
}

func TestClockTolerance(t *testing.T) {
	s := authtest.NewSigner(issuer, "kid-a")
	path := filepath.Join(t.TempDir(), "jwks.json")
	_ = os.WriteFile(path, s.JWKS(), 0o600)
	a, _ := authn.New(context.Background(), authn.Config{Env: "local", JWTIssuer: issuer, JWKSURL: path})
	defer a.Stop()
	if got := reason(a.VerifyToken(s.SignFor(authtest.User(1, 1, "client"), -4*time.Second))); got != "accepted" {
		t.Fatalf("4 s past exp: %s", got)
	}
	if got := reason(a.VerifyToken(s.SignFor(authtest.User(1, 1, "client"), -6*time.Second))); got != authn.ReasonExpired {
		t.Fatalf("6 s past exp: %s", got)
	}
}

func TestMiddlewareAndNoTokenLeak(t *testing.T) {
	s := authtest.NewSigner(issuer, "kid-a")
	path := filepath.Join(t.TempDir(), "jwks.json")
	_ = os.WriteFile(path, s.JWKS(), 0o600)
	l := &logs{}
	a, _ := authn.New(context.Background(), authn.Config{Env: "local", JWTIssuer: issuer, JWKSURL: path, Logger: logger(l)})
	defer a.Stop()

	var seen *authn.Principal
	var role string
	h := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = authn.PrincipalFrom(r.Context())
		role = r.Header.Get("x-role")
	}))
	token := s.Sign(authtest.User(12, 5, "client_admin"))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-role", "admin")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen == nil || seen.Role() != "client_admin" || role != "" {
		t.Fatalf("principal %v, x-role %q", seen, role)
	}
	if id, _ := seen.CompanyID(); id != 5 {
		t.Fatalf("company %d", id)
	}

	bad := s.Sign(authtest.User(12, 5, "client").With(map[string]any{"c_id": nil}))
	rec := httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+bad)
	h.ServeHTTP(rec, req)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("shape: %d", rec.Code)
	}
	slog.New(slog.NewTextHandler(l, nil)).Info("principal", "p", seen)
	out := l.String()
	if !strings.Contains(out, "claims don't fit") || strings.Contains(out, token) || strings.Contains(out, bad) {
		t.Fatalf("logs: %s", out)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met")
}
