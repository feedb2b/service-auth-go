// Package authz makes every endpoint private by default and decides, from the
// service's permission map, whether the caller may proceed and with which
// access level (spec §7).
//
//	z, err := authz.New(permissions, authenticator)
//	r := z.Router(http.NewServeMux())
//	r.Handle("GET /orders", authz.Require(OrdersRead), listOrders)
//	r.Handle("GET /health", authz.Public(), health)
//	err = z.Check()                     // before serving
//	http.ListenAndServe(":3000", authenticator.Middleware(r))
package authz

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/feedb2b/service-auth-go/authn"
	"github.com/feedb2b/service-auth-go/internal/core"
)

// Authorizer holds the validated map and the routes registered through it.
type Authorizer struct {
	m      Map
	authn  *authn.Authenticator
	logger *slog.Logger

	mu     sync.Mutex
	routes map[string]Mark // pattern → mark
}

// Option tunes an Authorizer.
type Option func(*Authorizer)

// WithLogger sets the logger; default: the Authenticator's.
func WithLogger(l *slog.Logger) Option { return func(z *Authorizer) { z.logger = l } }

// ErrNoAuthentication: authorization needs the authentication component.
var ErrNoAuthentication = errors.New("authz requires an *authn.Authenticator (authn.New)")

// New validates the map (every problem in one *MapError) and logs warnings.
func New(m Map, a *authn.Authenticator, opts ...Option) (*Authorizer, error) {
	if a == nil {
		return nil, ErrNoAuthentication
	}
	z := &Authorizer{m: m, authn: a, logger: a.Logger(), routes: map[string]Mark{}}
	for _, opt := range opts {
		opt(z)
	}
	errs, warnings := ValidateRaw(m.Raw())
	for _, w := range warnings {
		z.logger.Warn("permission map: " + w.String())
	}
	if len(errs) > 0 {
		return nil, &MapError{Problems: errs}
	}
	return z, nil
}

// Mark is how an endpoint is opened: Require(permission) or Public().
type Mark struct {
	public     bool
	permission Permission
}

// Require marks an endpoint as needing permission p.
func Require(p Permission) Mark { return Mark{permission: p} }

// Public opens an endpoint to anyone (a token is still verified if sent).
func Public() Mark { return Mark{public: true} }

func (m Mark) valid() bool { return m.public != (m.permission != "") }

// Router registers routes on a ServeMux with their mark. Serve it (wrapped
// in the Authenticator's middleware) instead of the mux.
type Router struct {
	z   *Authorizer
	mux *http.ServeMux
}

// Router wraps mux. Register every route through the returned Router.
func (z *Authorizer) Router(mux *http.ServeMux) *Router { return &Router{z: z, mux: mux} }

// Handle registers pattern (ServeMux syntax, e.g. "GET /orders/{id}") with
// its mark.
func (r *Router) Handle(pattern string, mark Mark, h http.Handler) {
	r.z.mu.Lock()
	r.z.routes[pattern] = mark
	r.z.mu.Unlock()
	r.mux.Handle(pattern, r.z.guard(pattern, mark, h))
}

// HandleFunc is Handle for a function.
func (r *Router) HandleFunc(pattern string, mark Mark, f func(http.ResponseWriter, *http.Request)) {
	r.Handle(pattern, mark, http.HandlerFunc(f))
}

// ServeHTTP refuses (403) any route that was registered on the mux directly,
// bypassing the Router (fail-closed); everything else goes to the mux.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	_, pattern := r.mux.Handler(req)
	if pattern != "" {
		r.z.mu.Lock()
		_, known := r.z.routes[pattern]
		r.z.mu.Unlock()
		if !known {
			r.z.logger.Error(fmt.Sprintf("route %q was not registered through authz; denied (fail-closed)", pattern))
			core.Forbidden(w, "")
			return
		}
	}
	r.mux.ServeHTTP(w, req)
}

// Check is the startup check (spec §7.3): every registered permission must be
// in the map, and every mark valid. Unused permissions are a warning. Call it
// after registering all routes and before serving.
func (z *Authorizer) Check() error {
	z.mu.Lock()
	defer z.mu.Unlock()
	var offenders []string
	used := map[Permission]bool{}
	protected, public := 0, 0
	for pattern, mark := range z.routes {
		switch {
		case !mark.valid():
			offenders = append(offenders, pattern+": needs exactly one of Require(...) or Public()")
		case mark.public:
			public++
		default:
			if _, ok := z.m[mark.permission]; !ok {
				offenders = append(offenders, fmt.Sprintf("%s: permission %q is not in the map", pattern, mark.permission))
				continue
			}
			used[mark.permission] = true
			protected++
		}
	}
	if len(offenders) > 0 {
		sort.Strings(offenders)
		msg := "endpoint authorization check failed:\n- " + strings.Join(offenders, "\n- ")
		z.logger.Error(msg)
		return errors.New(msg)
	}
	var unused []string
	for p := range z.m {
		if !used[p] {
			unused = append(unused, string(p))
		}
	}
	if len(unused) > 0 {
		sort.Strings(unused)
		z.logger.Warn("permissions not used by any endpoint: " + strings.Join(unused, ", "))
	}
	z.logger.Info(fmt.Sprintf("%d permissions, %d protected and %d public routes", len(z.m), protected, public))
	return nil
}

// guard is the decision for one route (spec §7.4).
func (z *Authorizer) guard(pattern string, mark Mark, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !mark.valid() {
			z.logger.Error(fmt.Sprintf("route %q has no valid mark at request time; denied (fail-closed)", pattern))
			core.Forbidden(w, string(mark.permission))
			return
		}
		principal, ran := authn.Lookup(r.Context())
		if !ran {
			// The middleware didn't run (route served outside it): verify here.
			for _, name := range core.ReservedIdentityHeaders {
				r.Header.Del(name)
			}
			p, err := z.authn.VerifyRequest(r.Header)
			if err != nil {
				core.Unauthorized(w, `Bearer error="invalid_token"`)
				return
			}
			principal = p
		}
		access := &Access{
			principal:  principal,
			origin:     header(r, core.OriginHeader),
			lastCaller: header(r, core.LastCallerHeader),
		}
		if !mark.public {
			if _, inMap := z.m[mark.permission]; !inMap {
				z.logger.Error(fmt.Sprintf("route %q uses permission %q, which is not in the map; denied (fail-closed)", pattern, mark.permission))
				core.Forbidden(w, string(mark.permission))
				return
			}
			if principal == nil {
				core.Unauthorized(w, "Bearer")
				return
			}
			level := z.m[mark.permission].of(principal.Role())
			if level == "" || level == None {
				z.logger.Debug(fmt.Sprintf("403 %s (%s) lacks %s on %s %s",
					principal.Subject(), principal.Role(), mark.permission, r.Method, r.URL.Path))
				core.Forbidden(w, string(mark.permission))
				return
			}
			access.accessType = level
			access.permission = mark.permission
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessKey{}, access)))
	})
}

func header(r *http.Request, name string) string {
	return strings.TrimSpace(r.Header.Get(name))
}
