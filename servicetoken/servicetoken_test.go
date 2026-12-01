package servicetoken

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/feedb2b/service-auth-go/internal/core"
)

const secret = "very-secret"

// fakeAuth answers /oauth/token from a queue of responses (status, token,
// expires_in); the last one repeats.
type fakeAuth struct {
	mu      sync.Mutex
	queue   []reply
	calls   atomic.Int32
	server  *httptest.Server
	lastReq *http.Request
	body    map[string]string
}

type reply struct {
	status  int
	token   string
	expires float64
}

func newFakeAuth(t *testing.T, replies ...reply) *fakeAuth {
	f := &fakeAuth{queue: replies}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		f.mu.Lock()
		rep := f.queue[0]
		if len(f.queue) > 1 {
			f.queue = f.queue[1:]
		}
		f.lastReq = r
		_ = json.NewDecoder(r.Body).Decode(&f.body)
		f.mu.Unlock()
		if rep.status != 200 {
			w.WriteHeader(rep.status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": rep.token, "token_type": "Bearer", "expires_in": rep.expires})
	}))
	t.Cleanup(f.server.Close)
	return f
}

// set replaces the queue.
func (f *fakeAuth) set(r ...reply) {
	f.mu.Lock()
	f.queue = r
	f.mu.Unlock()
}

type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type env struct {
	clock *core.FakeClock
	logs  *logs
	fatal chan error
}

func setup(cfg *Config, url string) (*env, []Option) {
	e := &env{clock: core.NewFakeClock(time.Unix(1_800_000_000, 0)), logs: &logs{}, fatal: make(chan error, 1)}
	cfg.Logger = slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg.OnFatal = func(err error) { e.fatal <- err }
	if cfg.AuthURL == "" {
		cfg.AuthURL = url
	}
	if cfg.ClientID == "" {
		cfg.ClientID = "orders"
	}
	cfg.ClientSecret = secret
	return e, []Option{WithClock(e.clock), WithRandom(func() float64 { return 0.5 })}
}

func intp(v int) *int { return &v }

func TestLocalShadowNoCall(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "real", 120})
	cfg := Config{Env: "local", ShadowToken: "Bearer shadow-jwt"}
	_, opts := setup(&cfg, auth.server.URL)
	tok, err := Start(context.Background(), cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Stop()
	if tok.Token() != "shadow-jwt" || tok.FullToken() != "Bearer shadow-jwt" || tok.TokenType() != "Bearer" {
		t.Fatalf("shadow: %q %q", tok.Token(), tok.FullToken())
	}
	if auth.calls.Load() != 0 {
		t.Fatal("auth-v2 called at startup")
	}
	// manual fetch replaces it, no timers
	if _, err := tok.Fetch(); err != nil {
		t.Fatal(err)
	}
	if tok.FullToken() != "Bearer real" {
		t.Fatal(tok.FullToken())
	}
}

func TestShadowNormalization(t *testing.T) {
	// "Bearer " is trimmed to "Bearer" first, which has no prefix to strip (same as NestJS).
	for in, want := range map[string]string{"x": "x", "bearer   lower": "lower", "Bearer  tok ": "tok", "Bearer ": "Bearer", "": ""} {
		cfg := Config{Env: "local", ShadowToken: in}
		_, opts := setup(&cfg, "http://unused")
		tok, _ := Start(context.Background(), cfg, opts...)
		if tok.Token() != want {
			t.Errorf("%q → %q, want %q", in, tok.Token(), want)
		}
		tok.Stop()
	}
}

func TestClusterStartupRequestShape(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 3600})
	cfg := Config{Env: "playground"}
	_, opts := setup(&cfg, auth.server.URL)
	tok, err := Start(context.Background(), cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Stop()
	if auth.lastReq.URL.Path != "/oauth/token" || auth.lastReq.Header.Get("X-Token-Audience") != "microservice" {
		t.Fatalf("request: %s %v", auth.lastReq.URL.Path, auth.lastReq.Header)
	}
	if auth.body["grant_type"] != "client_credentials" || auth.body["client_id"] != "orders" || auth.body["client_secret"] != secret {
		t.Fatalf("body: %v", auth.body)
	}
	if tok.FullToken() != "Bearer t1" {
		t.Fatal(tok.FullToken())
	}
}

func TestClusterStartupFailsAfterRetries(t *testing.T) {
	auth := newFakeAuth(t, reply{503, "", 0})
	cfg := Config{Env: "playground", Retry: intp(2)}
	e, opts := setup(&cfg, auth.server.URL)
	done := make(chan error, 1)
	go func() {
		_, err := Start(context.Background(), cfg, opts...)
		done <- err
	}()
	e.clock.WaitPending(1)
	e.clock.Advance(time.Second)
	e.clock.WaitPending(1)
	e.clock.Advance(2 * time.Second)
	err := <-done
	if err == nil || !strings.Contains(err.Error(), "after 3 attempt") || !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("err: %v", err)
	}
	if auth.calls.Load() != 3 {
		t.Fatalf("calls: %d", auth.calls.Load())
	}
}

func TestInvalidResponses(t *testing.T) {
	for _, body := range []string{`{}`, `{"access_token":"","token_type":"Bearer","expires_in":3600}`,
		`{"access_token":"a","token_type":"mac","expires_in":3600}`, `{"access_token":"a","token_type":"Bearer","expires_in":"3600"}`,
		`{"access_token":"a","token_type":"Bearer","expires_in":0}`, `not json`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
		cfg := Config{Env: "playground"}
		_, opts := setup(&cfg, srv.URL)
		_, err := Start(context.Background(), cfg, opts...)
		if err == nil || !strings.Contains(err.Error(), "invalid token response") {
			t.Errorf("%s: %v", body, err)
		}
		srv.Close()
	}
}

func TestRefreshAt95Percent(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 3600}, reply{200, "t2", 3600})
	cfg := Config{Env: "playground"}
	e, opts := setup(&cfg, auth.server.URL)
	tok, err := Start(context.Background(), cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Stop()
	e.clock.Advance(3419 * time.Second)
	if auth.calls.Load() != 1 {
		t.Fatal("refreshed too early")
	}
	e.clock.Advance(time.Second)
	waitFor(t, func() bool { return tok.Token() == "t2" })
}

func TestOverrideFitsAndMisfits(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 1800}, reply{200, "t2", 3600}, reply{200, "t3", 3600})
	cfg := Config{Env: "playground", RefreshIntervalSeconds: intp(3540)}
	e, opts := setup(&cfg, auth.server.URL)
	tok, err := Start(context.Background(), cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Stop()
	if !strings.Contains(e.logs.String(), "doesn't fit token lifetime 1800s") {
		t.Fatal("misfit not logged")
	}
	e.clock.Advance(1710 * time.Second) // 95% of 1800
	waitFor(t, func() bool { return tok.Token() == "t2" })
	e.clock.Advance(3539 * time.Second)
	if tok.Token() != "t2" {
		t.Fatal("override not used")
	}
	e.clock.Advance(time.Second)
	waitFor(t, func() bool { return tok.Token() == "t3" })
}

func TestRefreshFailureKeepsTokenAndRecovers(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 3600}, reply{503, "", 0}, reply{503, "", 0}, reply{200, "t2", 3600})
	cfg := Config{Env: "playground"}
	e, opts := setup(&cfg, auth.server.URL)
	tok, _ := Start(context.Background(), cfg, opts...)
	defer tok.Stop()
	e.clock.Advance(3420 * time.Second)
	waitFor(t, func() bool { return auth.calls.Load() == 2 })
	e.clock.WaitPending(2)
	if tok.Token() != "t1" || !strings.Contains(e.logs.String(), "refresh failed (attempt 1), token expires in 3m") {
		t.Fatalf("token %q logs %s", tok.Token(), e.logs.String())
	}
	e.clock.Advance(time.Second)
	waitFor(t, func() bool { return auth.calls.Load() == 3 })
	e.clock.WaitPending(2)
	e.clock.Advance(2 * time.Second)
	waitFor(t, func() bool { return tok.Token() == "t2" })
	waitFor(t, func() bool { return strings.Contains(e.logs.String(), "recovered after 3 attempts") })
	select {
	case err := <-e.fatal:
		t.Fatal(err)
	default:
	}
}

func TestExitExactlyAtExpiry(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 3600}, reply{503, "", 0})
	cfg := Config{Env: "playground", Retry: intp(1)}
	e, opts := setup(&cfg, auth.server.URL)
	tok, _ := Start(context.Background(), cfg, opts...)
	defer tok.Stop()
	e.clock.Advance(3420 * time.Second)
	for i := 0; i < 30; i++ {
		e.clock.WaitPending(2)
		e.clock.Advance(6 * time.Second)
		select {
		case <-e.fatal:
			if now := e.clock.Now(); now.Before(time.Unix(1_800_000_000+3600, 0)) {
				t.Fatalf("exited early at %v", now)
			}
			if auth.calls.Load() <= 3 {
				t.Fatalf("RETRY limited refreshes: %d calls", auth.calls.Load())
			}
			return
		default:
		}
	}
	t.Fatal("never exited")
}

func TestManualFetchFailureNeverExits(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 3600}, reply{503, "", 0})
	cfg := Config{Env: "playground"}
	e, opts := setup(&cfg, auth.server.URL)
	tok, _ := Start(context.Background(), cfg, opts...)
	defer tok.Stop()
	rec := httptest.NewRecorder()
	tok.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/serviceAuth/token", nil))
	if rec.Code != 502 || tok.Token() != "t1" {
		t.Fatalf("code %d token %q", rec.Code, tok.Token())
	}
	select {
	case <-e.fatal:
		t.Fatal("exited")
	default:
	}
	auth.set(reply{200, "t2", 3600})
	rec = httptest.NewRecorder()
	tok.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/serviceAuth/token", nil))
	if rec.Code != 200 || tok.Token() != "t2" {
		t.Fatalf("code %d token %q", rec.Code, tok.Token())
	}
}

func TestShutdownStopsTimers(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "t1", 3600}, reply{200, "late", 3600})
	cfg := Config{Env: "playground"}
	e, opts := setup(&cfg, auth.server.URL)
	tok, _ := Start(context.Background(), cfg, opts...)
	tok.Stop()
	e.clock.Advance(4000 * time.Second)
	time.Sleep(20 * time.Millisecond)
	if auth.calls.Load() != 1 || tok.Token() != "t1" {
		t.Fatalf("calls %d token %q", auth.calls.Load(), tok.Token())
	}
}

func TestConfig(t *testing.T) {
	if _, err := (Config{Env: "local"}).settings(); err == nil || !strings.Contains(err.Error(), "AuthURL, ClientID, ClientSecret") {
		t.Fatalf("missing: %v", err)
	}
	base := Config{Env: "playground", AuthURL: "http://a/", ClientID: "x", ClientSecret: "y"}
	c := base
	c.RefreshIntervalSeconds = intp(59)
	if _, err := c.settings(); err == nil {
		t.Fatal("59 accepted")
	}
	c = base
	c.Retry = intp(50)
	s, _ := c.settings()
	if s.retry != 10 || s.authURL != "http://a" {
		t.Fatalf("%+v", s)
	}
	t.Setenv("REQUEST_INTERVAL", "3540")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "TOKEN_REFRESH_INTERVAL_SECONDS") {
		t.Fatalf("legacy: %v", err)
	}
}

func TestSecretsNeverLogged(t *testing.T) {
	auth := newFakeAuth(t, reply{200, "tok-value-1", 3600}, reply{503, "", 0})
	cfg := Config{Env: "playground", Retry: intp(1)}
	e, opts := setup(&cfg, auth.server.URL)
	tok, _ := Start(context.Background(), cfg, opts...)
	defer tok.Stop()
	e.clock.Advance(3420 * time.Second)
	e.clock.WaitPending(2)
	e.clock.Advance(time.Second)
	slog.New(slog.NewTextHandler(e.logs, nil)).Info("config", "cfg", cfg)
	out := e.logs.String()
	if strings.Contains(out, secret) || strings.Contains(out, "tok-value-1") {
		t.Fatalf("leak: %s", out)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not met")
}

var _ = errors.New
