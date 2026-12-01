package authz_test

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
	"testing"

	"github.com/feedb2b/service-auth-go/authn"
	"github.com/feedb2b/service-auth-go/authtest"
	"github.com/feedb2b/service-auth-go/authz"
)

const (
	OrdersRead   authz.Permission = "orders:read"
	OrdersDelete authz.Permission = "orders:delete"
)

var perms = authz.Map{
	OrdersRead:   {Admin: authz.All, ClientAdmin: authz.Company, Client: authz.Own, Integration: authz.Company, Microservice: authz.All},
	OrdersDelete: {Admin: authz.All, ClientAdmin: authz.Company, Client: authz.None, Integration: authz.None, Microservice: authz.None},
}

func setup(t *testing.T, out *bytes.Buffer) (*authn.Authenticator, *authtest.Signer) {
	s := authtest.NewSigner("urn:feedb2b:auth:test", "kid-a")
	path := filepath.Join(t.TempDir(), "jwks.json")
	_ = os.WriteFile(path, s.JWKS(), 0o600)
	a, err := authn.New(context.Background(), authn.Config{
		Env: "local", JWTIssuer: s.Issuer, JWKSURL: path, Logger: slog.New(slog.NewTextHandler(out, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Stop)
	return a, s
}

func TestNewRequiresAuthentication(t *testing.T) {
	if _, err := authz.New(perms, nil); !errors.Is(err, authz.ErrNoAuthentication) {
		t.Fatal(err)
	}
}

func TestMapErrorsAndWarnings(t *testing.T) {
	var out bytes.Buffer
	a, _ := setup(t, &out)
	_, err := authz.New(authz.Map{
		"Bad:Key":     perms[OrdersRead],
		"orders:edit": {Admin: authz.All}, // other roles missing
		"orders:x":    {Admin: authz.All, ClientAdmin: authz.None, Client: authz.None, Integration: authz.None, Microservice: authz.Own},
	}, a)
	var me *authz.MapError
	if !errors.As(err, &me) || len(me.Problems) != 3 {
		t.Fatalf("got %v", err)
	}
	out.Reset()
	if _, err := authz.New(authz.Map{"a:b": {Admin: authz.Company, ClientAdmin: authz.None, Client: authz.None, Integration: authz.None, Microservice: authz.None}}, a); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "admin_company") {
		t.Fatal("admin company not warned")
	}
}

func TestCheck(t *testing.T) {
	var out bytes.Buffer
	a, _ := setup(t, &out)
	z, _ := authz.New(perms, a)
	r := z.Router(http.NewServeMux())
	r.HandleFunc("GET /a", authz.Require("orders:missing"), func(http.ResponseWriter, *http.Request) {})
	r.HandleFunc("GET /b", authz.Mark{}, func(http.ResponseWriter, *http.Request) {})
	err := z.Check()
	if err == nil || !strings.Contains(err.Error(), `"orders:missing" is not in the map`) || !strings.Contains(err.Error(), "GET /b: needs exactly one") {
		t.Fatalf("check: %v", err)
	}

	z2, _ := authz.New(perms, a)
	r2 := z2.Router(http.NewServeMux())
	r2.HandleFunc("GET /orders", authz.Require(OrdersRead), func(http.ResponseWriter, *http.Request) {})
	out.Reset()
	if err := z2.Check(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not used by any endpoint: orders:delete") {
		t.Fatalf("unused warning: %s", out.String())
	}
}

func TestFailClosedForUnregisteredRoutes(t *testing.T) {
	var out bytes.Buffer
	a, _ := setup(t, &out)
	z, _ := authz.New(perms, a)
	mux := http.NewServeMux()
	r := z.Router(mux)
	r.HandleFunc("GET /orders", authz.Require(OrdersRead), func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /sneaky", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }) // bypasses the Router

	srv := httptest.NewServer(a.Middleware(r))
	defer srv.Close()
	res, _ := http.Get(srv.URL + "/sneaky")
	if res.StatusCode != 403 || !strings.Contains(out.String(), "not registered through authz") {
		t.Fatalf("sneaky: %d", res.StatusCode)
	}
	res, _ = http.Get(srv.URL + "/nope")
	if res.StatusCode != 404 {
		t.Fatalf("unknown route: %d", res.StatusCode)
	}
}

func TestDecisionWithoutMiddleware(t *testing.T) {
	var out bytes.Buffer
	a, s := setup(t, &out)
	z, _ := authz.New(perms, a)
	r := z.Router(http.NewServeMux())
	var access *authz.Access
	r.HandleFunc("GET /orders", authz.Require(OrdersRead), func(_ http.ResponseWriter, req *http.Request) {
		access = authz.AccessFrom(req.Context())
	})
	srv := httptest.NewServer(r) // not wrapped in a.Middleware: the route still verifies
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/orders", nil)
	req.Header.Set("Authorization", "Bearer "+s.Sign(authtest.User(4, 3, "client")))
	req.Header.Set("x-origin", " dashboard ")
	res, _ := http.DefaultClient.Do(req)
	if res.StatusCode != 200 || access.Type() != authz.Own || access.Permission() != OrdersRead || access.Origin() != "dashboard" {
		t.Fatalf("%d %+v", res.StatusCode, access)
	}
	res, _ = http.Get(srv.URL + "/orders")
	if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("no token: %d", res.StatusCode)
	}
}
