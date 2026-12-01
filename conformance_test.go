// Runs the shared conformance fixtures (testdata/conformance, a copy of the
// spec's fixtures; or CONFORMANCE_DIR) against this module, like the NestJS
// runner.
package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/feedb2b/service-auth-go/authn"
	"github.com/feedb2b/service-auth-go/authz"
)

func fixturesDir(t *testing.T) string {
	dir := os.Getenv("CONFORMANCE_DIR")
	if dir == "" {
		dir = filepath.Join("testdata", "conformance")
	}
	if _, err := os.Stat(filepath.Join(dir, "tokens.json")); err != nil {
		t.Skip("conformance fixtures not found at " + dir)
	}
	abs, _ := filepath.Abs(dir)
	return abs
}

func load(t *testing.T, dir, file string, out any) {
	raw, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
}

type tokensFile struct {
	Issuer string `json:"issuer"`
	Tokens []struct {
		Name   string         `json:"name"`
		Token  string         `json:"token"`
		Expect map[string]any `json:"expect"`
	} `json:"tokens"`
	CookieCases []struct {
		Name   string         `json:"name"`
		Token  string         `json:"token"`
		Expect map[string]any `json:"expect"`
	} `json:"cookieCases"`
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newAuthn(t *testing.T, dir, issuer string) *authn.Authenticator {
	a, err := authn.New(context.Background(), authn.Config{
		Env: "local", JWTIssuer: issuer, JWKSURL: filepath.Join(dir, "keys", "jwks.json"), Logger: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Stop)
	return a
}

// fields renders a principal like the fixtures do (no token).
func fields(p *authn.Principal) map[string]any {
	if p == nil {
		return nil
	}
	out := map[string]any{
		"kind": p.Kind(), "subject": p.Subject(), "role": p.Role(),
		"audience": p.Audience(), "expiresAt": float64(p.ExpiresAt()),
	}
	if id, ok := p.UserID(); ok {
		out["userId"] = float64(id)
	}
	if id, ok := p.IntegrationID(); ok {
		out["integrationId"] = float64(id)
	}
	if id, ok := p.MicroserviceID(); ok {
		out["microserviceId"] = float64(id)
	}
	if id, ok := p.CompanyID(); ok {
		out["companyId"] = float64(id)
	}
	return out
}

func subset(t *testing.T, label string, got, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if sub, ok := v.(map[string]any); ok {
			g, _ := got[k].(map[string]any)
			subset(t, label+"."+k, g, sub)
			continue
		}
		if g, ok := got[k]; !ok || !equal(g, v) {
			t.Errorf("%s.%s: got %v, want %v", label, k, got[k], v)
		}
	}
}

func equal(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func outcome(p *authn.Principal, err error) map[string]any {
	var e *authn.Error
	if errors.As(err, &e) {
		return map[string]any{"reason": e.Reason}
	}
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{"principal": fields(p)}
}

func TestTokens(t *testing.T) {
	dir := fixturesDir(t)
	var f tokensFile
	load(t, dir, "tokens.json", &f)
	a := newAuthn(t, dir, f.Issuer)
	byName := map[string]string{}
	for _, tok := range f.Tokens {
		byName[tok.Name] = tok.Token
		t.Run(tok.Name, func(t *testing.T) {
			check(t, outcome(a.VerifyToken(tok.Token)), tok.Expect)
		})
	}
	for _, c := range f.CookieCases {
		t.Run(c.Name, func(t *testing.T) {
			h := http.Header{"Cookie": {core_cookie + "=" + byName[c.Token]}}
			check(t, outcome(a.VerifyRequest(h)), c.Expect)
		})
	}
}

const core_cookie = "__Host-access_token"

func check(t *testing.T, got, want map[string]any) {
	t.Helper()
	if reason, ok := want["reason"]; ok {
		if got["reason"] != reason {
			t.Fatalf("got %v, want reason %v", got, reason)
		}
		return
	}
	p, _ := got["principal"].(map[string]any)
	if p == nil {
		t.Fatalf("got %v, want a principal", got)
	}
	subset(t, "principal", p, want["principal"].(map[string]any))
}

type serviceFile struct {
	Permissions map[string]map[string]string `json:"permissions"`
	Endpoints   []struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		Mark   string `json:"mark"`
	} `json:"endpoints"`
}

type requestsFile struct {
	Requests []struct {
		Name    string            `json:"name"`
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		Expect  struct {
			Status              int               `json:"status"`
			Headers             map[string]string `json:"headers"`
			Body                map[string]any    `json:"body"`
			Access              map[string]any    `json:"access"`
			SeenIdentityHeaders []string          `json:"seenIdentityHeaders"`
		} `json:"expect"`
	} `json:"requests"`
}

var reserved = []string{"x-user-id", "x-company-id", "x-integration-id", "x-microservice-id", "x-role", "x-subject", "x-token-exp", "x-access-type"}

func respond(w http.ResponseWriter, r *http.Request) {
	access := authz.AccessFrom(r.Context())
	nilIfEmpty := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	seen := []string{}
	for _, h := range reserved {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			seen = append(seen, h)
		}
	}
	sort.Strings(seen)
	body := map[string]any{
		"access": map[string]any{
			"principal":  fields(access.Principal()),
			"accessType": nilIfEmpty(string(access.Type())),
			"permission": nilIfEmpty(string(access.Permission())),
			"origin":     nilIfEmpty(access.Origin()),
			"lastCaller": nilIfEmpty(access.LastCaller()),
		},
		"seenIdentityHeaders": seen,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func rolesFrom(raw map[string]string) authz.Roles {
	return authz.Roles{
		Admin: authz.Level(raw["admin"]), ClientAdmin: authz.Level(raw["client_admin"]),
		Client: authz.Level(raw["client"]), Integration: authz.Level(raw["integration"]),
		Microservice: authz.Level(raw["microservice"]),
	}
}

func TestRequests(t *testing.T) {
	dir := fixturesDir(t)
	var tf tokensFile
	var sf serviceFile
	var rf requestsFile
	load(t, dir, "tokens.json", &tf)
	load(t, dir, "service.json", &sf)
	load(t, dir, "requests.json", &rf)

	a := newAuthn(t, dir, tf.Issuer)
	m := authz.Map{}
	for p, roles := range sf.Permissions {
		m[authz.Permission(p)] = rolesFrom(roles)
	}
	z, err := authz.New(m, a, authz.WithLogger(quiet))
	if err != nil {
		t.Fatal(err)
	}
	router := z.Router(http.NewServeMux())
	for _, e := range sf.Endpoints {
		mark := authz.Public()
		if e.Mark != "public" {
			mark = authz.Require(authz.Permission(e.Mark))
		}
		router.HandleFunc(e.Method+" "+e.Path, mark, respond)
	}
	if err := z.Check(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(a.Middleware(router))
	defer server.Close()

	tokens := map[string]string{}
	for _, tok := range tf.Tokens {
		tokens[tok.Name] = tok.Token
	}
	fill := regexp.MustCompile(`\{\{token:([a-z0-9_]+)\}\}`)

	for _, c := range rf.Requests {
		t.Run(c.Name, func(t *testing.T) {
			req, _ := http.NewRequest(c.Method, server.URL+c.Path, nil)
			for k, v := range c.Headers {
				req.Header.Set(k, fill.ReplaceAllStringFunc(v, func(s string) string {
					return tokens[fill.FindStringSubmatch(s)[1]]
				}))
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, _ := io.ReadAll(res.Body)
			if res.StatusCode != c.Expect.Status {
				t.Fatalf("status %d, want %d (%s)", res.StatusCode, c.Expect.Status, raw)
			}
			for k, v := range c.Expect.Headers {
				if got := res.Header.Get(k); got != v {
					t.Errorf("header %s: %q, want %q", k, got, v)
				}
			}
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			if c.Expect.Body != nil && !equal(body, c.Expect.Body) {
				t.Errorf("body %s, want %v", raw, c.Expect.Body)
			}
			if c.Expect.Access != nil {
				got, _ := body["access"].(map[string]any)
				subset(t, "access", got, c.Expect.Access)
			}
			if c.Expect.SeenIdentityHeaders != nil {
				got := []string{}
				for _, h := range body["seenIdentityHeaders"].([]any) {
					got = append(got, h.(string))
				}
				if !slices.Equal(got, c.Expect.SeenIdentityHeaders) {
					t.Errorf("seen %v, want %v", got, c.Expect.SeenIdentityHeaders)
				}
			}
		})
	}
}

type mapsFile struct {
	Cases []struct {
		Name   string                       `json:"name"`
		Map    map[string]map[string]string `json:"map"`
		Expect struct {
			Errors   []problem `json:"errors"`
			Warnings []problem `json:"warnings"`
		} `json:"expect"`
	} `json:"cases"`
}

type problem struct {
	Permission string `json:"permission"`
	Problem    string `json:"problem"`
}

func keys(ps []authz.Problem) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Permission+"|"+p.Code)
	}
	sort.Strings(out)
	return out
}

func want(ps []problem) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Permission+"|"+p.Problem)
	}
	sort.Strings(out)
	return out
}

func TestPermissionMaps(t *testing.T) {
	dir := fixturesDir(t)
	var f mapsFile
	load(t, dir, "permission-maps.json", &f)
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			errs, warns := authz.ValidateRaw(c.Map)
			if g, w := keys(errs), want(c.Expect.Errors); strings.Join(g, ",") != strings.Join(w, ",") {
				t.Errorf("errors %v, want %v", g, w)
			}
			if g, w := keys(warns), want(c.Expect.Warnings); strings.Join(g, ",") != strings.Join(w, ",") {
				t.Errorf("warnings %v, want %v", g, w)
			}
		})
	}
}
