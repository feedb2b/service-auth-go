package authn

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/feedb2b/service-auth-go/internal/core"
)

const (
	maxJWKSBytes       = 64 * 1024
	fetchTimeout       = 10 * time.Second
	unknownKidCooldown = 30 * time.Second
)

// parseJWKS validates a JWKS document (spec §5.2). It returns the usable keys
// by kid, and a reason for each skipped key.
func parseJWKS(raw []byte) (map[string]*rsa.PublicKey, []string, error) {
	if len(raw) > maxJWKSBytes {
		return nil, nil, fmt.Errorf("JWKS document is larger than %d bytes", maxJWKSBytes)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, errors.New("JWKS document is not valid JSON")
	}
	if doc.Keys == nil {
		return nil, nil, errors.New(`JWKS document has no "keys" array`)
	}
	keys := map[string]*rsa.PublicKey{}
	seen := map[string]bool{}
	var skipped []string
	for i, k := range doc.Keys {
		kid, _ := k["kid"].(string)
		if kid != "" {
			if seen[kid] {
				return nil, nil, fmt.Errorf("JWKS document has a duplicate kid %q", kid)
			}
			seen[kid] = true
		}
		label := fmt.Sprintf("key #%d", i)
		if kid != "" {
			label += " (" + kid + ")"
		}
		if problem := unusable(k); problem != "" {
			skipped = append(skipped, label+": "+problem)
			continue
		}
		pub, err := rsaKey(k["n"].(string), k["e"].(string))
		if err != nil {
			skipped = append(skipped, label+": not a valid RSA public key")
			continue
		}
		keys[kid] = pub
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("JWKS document has no usable key")
	}
	return keys, skipped, nil
}

func unusable(k map[string]any) string {
	if k["kty"] != "RSA" {
		return "kty is not RSA"
	}
	if kid, _ := k["kid"].(string); kid == "" {
		return "missing kid"
	}
	if alg, ok := k["alg"]; ok && alg != "RS256" {
		return "alg is not RS256"
	}
	if use, ok := k["use"]; ok && use != "sig" {
		return "use is not sig"
	}
	if _, ok := k["n"].(string); !ok {
		return "missing n"
	}
	if _, ok := k["e"].(string); !ok {
		return "missing e"
	}
	return ""
}

func rsaKey(n64, e64 string) (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(n64)
	if err != nil {
		return nil, err
	}
	e, err := base64.RawURLEncoding.DecodeString(e64)
	if err != nil {
		return nil, err
	}
	if len(n) < 256 || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("unsupported RSA key size")
	}
	exp := 0
	for _, b := range e {
		exp = exp<<8 | int(b)
	}
	if exp < 3 {
		return nil, errors.New("bad exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}, nil
}

// keyStore holds the verification keys by kid and keeps them fresh (spec §5.3).
type keyStore struct {
	s      settings
	clock  core.Clock
	client *http.Client
	read   func(path string) ([]byte, error)
	random func() float64

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	loadedAt    time.Time
	lastFetch   time.Time
	refreshT    core.Timer
	retrying    bool
	flight      core.Flight[struct{}]
	ctx         context.Context
	cancel      context.CancelFunc
	lastUnkWarn time.Time
}

func newKeyStore(s settings, clock core.Clock) *keyStore {
	ctx, cancel := context.WithCancel(context.Background())
	return &keyStore{
		s:      s,
		clock:  clock,
		client: &http.Client{Timeout: fetchTimeout},
		read:   os.ReadFile,
		random: rand.Float64,
		ctx:    ctx,
		cancel: cancel,
	}
}

// start loads the keys. A broken key file is an error; an unreachable remote
// source is logged and retried in the background (start anyway).
func (k *keyStore) start() error {
	if !k.s.source.remote {
		raw, err := k.read(k.s.source.path)
		if err != nil {
			return fmt.Errorf("authn: reading the key file: %w", err)
		}
		if err := k.install(raw); err != nil {
			return fmt.Errorf("authn: key file %s: %w", k.s.source.path, err)
		}
		k.logLoaded()
		return nil
	}
	if err := k.fetch(); err != nil {
		k.s.logger.Error(fmt.Sprintf("JWKS could not be loaded at startup from %s: %v. Starting anyway; requests with a token get 401 until keys load.", k.s.source.url, err))
		go k.retryUntilLoaded()
		return nil
	}
	k.logLoaded()
	k.scheduleRefresh()
	return nil
}

func (k *keyStore) stop() {
	k.cancel()
	k.mu.Lock()
	if k.refreshT != nil {
		k.refreshT.Stop()
	}
	k.mu.Unlock()
}

func (k *keyStore) loaded() bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.keys != nil
}

func (k *keyStore) size() int {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.keys)
}

func (k *keyStore) lookup(kid string) *rsa.PublicKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.keys[kid]
}

// key returns the key for kid, re-reading the file or refetching (at most
// every 30 s) when it's unknown.
func (k *keyStore) key(kid string) *rsa.PublicKey {
	if key := k.lookup(kid); key != nil {
		return key
	}
	if !k.s.source.remote {
		raw, err := k.read(k.s.source.path)
		if err == nil {
			err = k.install(raw)
		}
		if err != nil {
			k.s.logger.Warn("key file re-read failed, keeping current keys: " + err.Error())
		}
		return k.lookup(kid)
	}
	k.mu.RLock()
	since := k.clock.Now().Sub(k.lastFetch)
	k.mu.RUnlock()
	if k.flight.Running() || since >= unknownKidCooldown {
		if err := k.fetch(); err != nil {
			k.s.logger.Error("JWKS refetch for an unknown kid failed: " + err.Error())
		}
	}
	return k.lookup(kid)
}

// fetch runs one remote fetch; concurrent callers share it.
func (k *keyStore) fetch() error {
	_, err, _ := k.flight.Do(func() (struct{}, error) {
		k.mu.Lock()
		k.lastFetch = k.clock.Now()
		k.mu.Unlock()
		raw, err := k.get()
		if err != nil {
			return struct{}{}, err
		}
		if k.ctx.Err() != nil {
			return struct{}{}, nil
		}
		return struct{}{}, k.install(raw)
	})
	return err
}

func (k *keyStore) get() ([]byte, error) {
	req, err := http.NewRequestWithContext(k.ctx, http.MethodGet, k.s.source.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("JWKS fetch failed: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxJWKSBytes))
		return nil, fmt.Errorf("JWKS fetch failed with status %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("JWKS fetch failed: %w", err)
	}
	return raw, nil
}

// install replaces the whole key set, so removed keys stop working.
func (k *keyStore) install(raw []byte) error {
	keys, skipped, err := parseJWKS(raw)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		k.s.logger.Warn("unusable JWKS key skipped: " + s)
	}
	k.mu.Lock()
	k.keys = keys
	k.loadedAt = k.clock.Now()
	k.mu.Unlock()
	return nil
}

func (k *keyStore) scheduleRefresh() {
	if k.ctx.Err() != nil || !k.s.source.remote {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.refreshT != nil {
		k.refreshT.Stop()
	}
	k.refreshT = k.clock.AfterFunc(time.Duration(k.s.refresh)*time.Second, func() { go k.refreshOnce() })
}

func (k *keyStore) refreshOnce() {
	if err := k.fetch(); err != nil {
		if k.ctx.Err() != nil {
			return
		}
		k.s.logger.Error(fmt.Sprintf("JWKS refresh failed, keeping the last good keys (%s): %v", k.age(), err))
		k.retryUntilLoaded()
		return
	}
	k.scheduleRefresh()
}

// retryUntilLoaded retries with backoff until a fetch succeeds, then resumes
// the normal refresh interval.
func (k *keyStore) retryUntilLoaded() {
	k.mu.Lock()
	if k.retrying {
		k.mu.Unlock()
		return
	}
	k.retrying = true
	hadKeys := k.keys != nil
	k.mu.Unlock()
	defer func() {
		k.mu.Lock()
		k.retrying = false
		k.mu.Unlock()
	}()
	for n := 1; ; n++ {
		if err := k.clock.Sleep(k.ctx, core.Backoff(n, k.random())); err != nil {
			return
		}
		if err := k.fetch(); err != nil {
			if k.ctx.Err() != nil {
				return
			}
			k.s.logger.Error(fmt.Sprintf("JWKS fetch retry %d failed (%s): %v", n, k.age(), err))
			continue
		}
		if hadKeys {
			k.s.logger.Info(fmt.Sprintf("JWKS refresh recovered after %d retries (%d keys)", n, k.size()))
		} else {
			k.s.logger.Info(fmt.Sprintf("JWKS loaded after %d retries (%d keys)", n, k.size()))
		}
		k.scheduleRefresh()
		return
	}
}

func (k *keyStore) age() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.loadedAt.IsZero() {
		return "no keys loaded yet"
	}
	return "last good keys are " + core.FormatDuration(k.clock.Now().Sub(k.loadedAt)) + " old"
}

func (k *keyStore) logLoaded() {
	refresh := ""
	if k.s.source.remote {
		refresh = fmt.Sprintf(" refresh=%ds", k.s.refresh)
	}
	k.s.logger.Info(fmt.Sprintf("mode=%s issuer=%s keys=%s (%d keys)%s audiences=%v",
		k.s.mode, k.s.issuer, k.s.source, k.size(), refresh, k.s.audiences))
}

// warnUnknownKid logs at most once a minute.
func (k *keyStore) warnUnknownKid(kid string) {
	k.mu.Lock()
	now := k.clock.Now()
	if now.Sub(k.lastUnkWarn) < time.Minute && !k.lastUnkWarn.IsZero() {
		k.mu.Unlock()
		return
	}
	k.lastUnkWarn = now
	k.mu.Unlock()
	k.s.logger.Warn(fmt.Sprintf("token rejected: kid %q is unknown after a key refresh", kid))
}
