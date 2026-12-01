// Package servicetoken gives a service its own microservice token from
// auth-v2, for calls it makes as itself (spec §6).
//
//	st, err := servicetoken.Start(ctx, cfg) // cluster: blocks for the first token
//	if err != nil { log.Fatal(err) }        // a service that can't authenticate doesn't start
//	req.Header.Set("Authorization", st.FullToken())
package servicetoken

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/feedb2b/service-auth-go/internal/core"
)

const (
	requestTimeout = 10 * time.Second
	maxBodyBytes   = 64 * 1024
)

// Response is auth-v2's token response.
type Response struct {
	AccessToken string  `json:"access_token"`
	TokenType   string  `json:"token_type"`
	ExpiresIn   float64 `json:"expires_in"`
}

// Token holds the service's own token. Safe for concurrent use.
type Token struct {
	s      settings
	clock  core.Clock
	client *http.Client
	random func() float64

	mu         sync.RWMutex
	token      string
	shadow     bool
	expiresAt  time.Time
	refreshT   core.Timer
	expiryT    core.Timer
	generation int
	looping    bool
	flight     core.Flight[Response]
	ctx        context.Context
	cancel     context.CancelFunc
}

// Option tunes Start; used by tests.
type Option func(*Token)

// WithClock replaces the time source.
func WithClock(c core.Clock) Option { return func(t *Token) { t.clock = c } }

// WithHTTPClient replaces the HTTP client (its timeout is kept as given).
func WithHTTPClient(c *http.Client) Option { return func(t *Token) { t.client = c } }

// WithRandom replaces the jitter source (0..1).
func WithRandom(f func() float64) Option { return func(t *Token) { t.random = f } }

// Start validates the config and obtains the token.
//   - local: never calls auth-v2; uses SHADOW_TOKEN.
//   - cluster: fetches with 1 + Retry attempts and backoff; returns an error
//     when all fail (main should exit). Then refreshes in the background.
func Start(ctx context.Context, cfg Config, opts ...Option) (*Token, error) {
	s, err := cfg.settings()
	if err != nil {
		return nil, err
	}
	t := &Token{
		s:      s,
		clock:  core.RealClock{},
		client: &http.Client{Timeout: requestTimeout},
		random: rand.Float64,
	}
	for _, opt := range opts {
		opt(t)
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	go func() {
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.ctx.Done():
		}
	}()

	if s.mode == core.Local {
		t.applyShadow()
		return t, nil
	}
	refresh := "95% of expires_in"
	if s.override > 0 {
		refresh = fmt.Sprintf("%ds (checked per token)", s.override)
	}
	s.logger.Info(fmt.Sprintf("mode=cluster service token source=auth-v2 %s refresh=%s startup retries=%d", s.authURL, refresh, s.retry))
	res, err := t.attempts(1 + s.retry)
	if err != nil {
		t.Stop()
		return nil, fmt.Errorf("service token startup fetch failed after %d attempt(s): %w; a service that can't authenticate doesn't start", 1+s.retry, err)
	}
	t.accept(res)
	s.logger.Info("service token obtained; expires in " + core.FormatDuration(time.Duration(res.ExpiresIn*float64(time.Second))))
	return t, nil
}

// Stop ends all timers and retries; a late response is discarded.
func (t *Token) Stop() {
	t.cancel()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.refreshT != nil {
		t.refreshT.Stop()
	}
	if t.expiryT != nil {
		t.expiryT.Stop()
	}
}

// Token is the raw token, or "" when there is none.
func (t *Token) Token() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.token
}

// TokenType is "Bearer", or "" when there is no token.
func (t *Token) TokenType() string {
	if t.Token() == "" {
		return ""
	}
	return "Bearer"
}

// FullToken is "Bearer <token>" for an Authorization header, or "".
func (t *Token) FullToken() string {
	if tok := t.Token(); tok != "" {
		return "Bearer " + tok
	}
	return ""
}

var bearerPrefix = regexp.MustCompile(`(?i)^bearer\s+`)

func (t *Token) applyShadow() {
	token := strings.TrimSpace(bearerPrefix.ReplaceAllString(t.s.shadow, ""))
	t.mu.Lock()
	t.token, t.shadow = token, token != ""
	t.mu.Unlock()
	if token != "" {
		t.s.logger.Info("mode=local service token source=shadow (SHADOW_TOKEN set)")
	} else {
		t.s.logger.Info("mode=local service token source=none (SHADOW_TOKEN empty: the token is '')")
		t.s.logger.Warn("SHADOW_TOKEN is empty: the service token is ''")
	}
}

// fetchOnce runs one request; concurrent callers share it.
func (t *Token) fetchOnce() (Response, error) {
	res, err, _ := t.flight.Do(t.request)
	return res, err
}

func (t *Token) request() (Response, error) {
	body, _ := json.Marshal(map[string]string{
		"grant_type": "client_credentials", "client_id": t.s.clientID, "client_secret": t.s.secret,
	})
	req, err := http.NewRequestWithContext(t.ctx, http.MethodPost, t.s.authURL+"/oauth/token", bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Token-Audience", "microservice")
	res, err := t.client.Do(req)
	if err != nil {
		return Response{}, errors.New("service token request failed: auth service unreachable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxBodyBytes))
		return Response{}, fmt.Errorf("service token request failed with status %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBodyBytes+1))
	if err != nil || len(raw) > maxBodyBytes {
		return Response{}, errors.New("auth service returned an invalid token response")
	}
	var out struct {
		AccessToken any `json:"access_token"`
		TokenType   any `json:"token_type"`
		ExpiresIn   any `json:"expires_in"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return Response{}, errors.New("auth service returned an invalid token response")
	}
	token, okT := out.AccessToken.(string)
	typ, _ := out.TokenType.(string)
	exp, okE := out.ExpiresIn.(float64)
	if !okT || token == "" || typ != "Bearer" || !okE || exp <= 0 || math.IsInf(exp, 0) {
		return Response{}, errors.New("auth service returned an invalid token response")
	}
	return Response{AccessToken: token, TokenType: "Bearer", ExpiresIn: exp}, nil
}

// attempts tries up to n times with backoff between attempts.
func (t *Token) attempts(n int) (Response, error) {
	var last error
	for i := 1; i <= n; i++ {
		if t.ctx.Err() != nil {
			return Response{}, errors.New("service token is stopped")
		}
		res, err := t.fetchOnce()
		if err == nil {
			return res, nil
		}
		last = err
		if i < n {
			wait := core.Backoff(i, t.random())
			t.s.logger.Warn(fmt.Sprintf("service token attempt %d of %d failed: %v. Retrying in %.1fs.", i, n, err, wait.Seconds()))
			if t.clock.Sleep(t.ctx, wait) != nil {
				return Response{}, errors.New("service token is stopped")
			}
		}
	}
	return Response{}, last
}

func (t *Token) accept(res Response) {
	t.mu.Lock()
	t.generation++
	t.token = res.AccessToken
	wasShadow := t.shadow
	t.shadow = false
	t.mu.Unlock()
	if wasShadow {
		t.s.logger.Warn("manual token request overrode the shadow token")
	}
	if t.s.mode == core.Local {
		return // local never starts a refresh timer
	}
	received := t.clock.Now()
	seconds, rejected := refreshPoint(res.ExpiresIn, t.s.override)
	if rejected {
		t.s.logger.Error(fmt.Sprintf("TOKEN_REFRESH_INTERVAL_SECONDS %ds doesn't fit token lifetime %.0fs (needs 60 ≤ value ≤ lifetime − 60); using 95%% (%ds) for this token",
			t.s.override, res.ExpiresIn, seconds))
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return
	}
	t.expiresAt = received.Add(time.Duration(res.ExpiresIn * float64(time.Second)))
	if t.refreshT != nil {
		t.refreshT.Stop()
	}
	if t.expiryT != nil {
		t.expiryT.Stop()
	}
	t.refreshT = t.clock.AfterFunc(time.Duration(seconds)*time.Second, func() { go t.refreshLoop() })
	t.expiryT = t.clock.AfterFunc(t.expiresAt.Sub(received), func() {
		if t.ctx.Err() == nil {
			t.s.onFatal(errors.New("service token expired without a successful refresh; exiting"))
		}
	})
}

// refreshLoop retries until a refresh succeeds or the token expires. Retry
// doesn't limit it; the expiry timer, not this loop, ends the process.
func (t *Token) refreshLoop() {
	t.mu.Lock()
	if t.looping || t.ctx.Err() != nil {
		t.mu.Unlock()
		return
	}
	t.looping = true
	generation := t.generation
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.looping = false
		t.mu.Unlock()
	}()

	current := func() bool {
		t.mu.RLock()
		defer t.mu.RUnlock()
		return t.ctx.Err() == nil && t.generation == generation
	}
	for n := 1; current(); n++ {
		res, err := t.fetchOnce()
		if !current() {
			return
		}
		if err == nil {
			t.accept(res)
			if n > 1 {
				t.s.logger.Info(fmt.Sprintf("service token refresh recovered after %d attempts", n))
			}
			return
		}
		t.mu.RLock()
		left := t.expiresAt.Sub(t.clock.Now())
		t.mu.RUnlock()
		t.s.logger.Error(fmt.Sprintf("service token refresh failed (attempt %d), token expires in %s: %v", n, core.FormatDuration(left), err))
		if left <= 0 {
			return
		}
		wait := core.Backoff(n, t.random())
		if wait > left {
			wait = left
		}
		if t.clock.Sleep(t.ctx, wait) != nil {
			return
		}
	}
}

// Fetch forces a fetch now (1 + Retry attempts). Success replaces the token
// (and re-arms the timers in a cluster). Never exits the process.
func (t *Token) Fetch() (Response, error) {
	if t.ctx.Err() != nil {
		return Response{}, errors.New("service token is stopped")
	}
	res, err := t.attempts(1 + t.s.retry)
	if err != nil {
		t.s.logger.Error("manual service token fetch failed: " + err.Error())
		return Response{}, err
	}
	t.accept(res)
	return res, nil
}

// Handler serves POST /serviceAuth/token (register it as public, and never
// route it from outside the mesh): 200 with the token response, or 502.
func (t *Token) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			core.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"statusCode": 405, "message": "Method Not Allowed"})
			return
		}
		res, err := t.Fetch()
		if err != nil {
			core.WriteJSON(w, http.StatusBadGateway, map[string]any{"statusCode": 502, "message": err.Error()})
			return
		}
		core.WriteJSON(w, http.StatusOK, res)
	})
}
