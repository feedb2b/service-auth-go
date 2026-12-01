// Package authn verifies the token of every incoming request with auth-v2's
// public keys and exposes the caller as a *Principal (spec §5).
//
//	a, err := authn.New(ctx, authn.ConfigFromEnv())
//	handler := a.Middleware(mux)            // every route
//	p := authn.PrincipalFrom(r.Context())   // in a handler; nil = no token
package authn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/feedb2b/service-auth-go/internal/core"
)

// Authenticator verifies tokens. Create it once per application with New.
type Authenticator struct {
	s     settings
	clock core.Clock
	keys  *keyStore
}

// Option tunes an Authenticator; used by tests.
type Option func(*options)

type options struct {
	clock core.Clock
	cwd   string
}

// WithClock replaces the time source (tests).
func WithClock(c core.Clock) Option { return func(o *options) { o.clock = c } }

// New validates the config and loads the keys. A key file that can't be read
// is an error. An unreachable remote JWKS is not: the authenticator starts,
// rejects tokens (no_keys) and retries in the background. Call Stop on
// shutdown.
func New(ctx context.Context, cfg Config, opts ...Option) (*Authenticator, error) {
	o := options{clock: core.RealClock{}}
	for _, opt := range opts {
		opt(&o)
	}
	if o.cwd == "" {
		o.cwd, _ = os.Getwd()
	}
	s, err := cfg.settings(o.cwd)
	if err != nil {
		return nil, err
	}
	a := &Authenticator{s: s, clock: o.clock, keys: newKeyStore(s, o.clock)}
	if err := a.keys.start(); err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		a.Stop()
	}()
	return a, nil
}

// Stop ends background key refreshes.
func (a *Authenticator) Stop() { a.keys.stop() }

// Logger is the component's logger (shared with authz).
func (a *Authenticator) Logger() *slog.Logger { return a.s.logger }

// VerifyToken verifies a raw token (Bearer rules). Errors are *Error.
func (a *Authenticator) VerifyToken(token string) (*Principal, error) {
	p, err := a.verify(token, false)
	if err != nil {
		a.logRejection(err)
	}
	return p, err
}

// VerifyRequest applies spec §5.4–§5.6 to request headers (HTTP or a WebSocket
// handshake). (nil, nil) = no token was presented; errors are *Error.
func (a *Authenticator) VerifyRequest(h http.Header) (*Principal, error) {
	kind, token := findToken(h)
	switch kind {
	case noToken, otherScheme:
		return nil, nil
	case emptyBearer:
		err := reject(ReasonEmptyBearer, "")
		a.logRejection(err)
		return nil, err
	}
	p, err := a.verify(token, kind == cookieToken)
	if err != nil {
		a.logRejection(err)
	}
	return p, err
}

func (a *Authenticator) logRejection(err error) {
	var e *Error
	if errors.As(err, &e) && e.Reason == ReasonClaimShape {
		a.s.logger.Error("token rejected, claims don't fit its type: " + e.Error())
		return
	}
	a.s.logger.Debug("token rejected: " + err.Error())
}

type ctxKey struct{}

type result struct{ principal *Principal }

// Middleware runs for every request: it deletes reserved identity headers,
// verifies the token once and stores the caller in the request context. A
// presented-but-invalid token is answered with 401 on every route.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range core.ReservedIdentityHeaders {
			r.Header.Del(name)
		}
		p, err := a.VerifyRequest(r.Header)
		if err != nil {
			core.Unauthorized(w, `Bearer error="invalid_token"`)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, result{p})))
	})
}

// PrincipalFrom returns the caller stored by Middleware; nil when no token
// was sent (or the middleware didn't run).
func PrincipalFrom(ctx context.Context) *Principal {
	p, _ := Lookup(ctx)
	return p
}

// Lookup is PrincipalFrom plus whether Middleware ran for this request.
func Lookup(ctx context.Context) (*Principal, bool) {
	r, ok := ctx.Value(ctxKey{}).(result)
	return r.principal, ok
}

// String describes the configuration (no secrets).
func (a *Authenticator) String() string {
	return fmt.Sprintf("authn mode=%s issuer=%s keys=%s", a.s.mode, a.s.issuer, a.s.source)
}
