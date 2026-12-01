# service-auth-go

Auth for FeedB2B Go services, in three packages that follow the shared [specification](../../spec/SPEC.md):

| Package | What it does | When it fails |
|---|---|---|
| `servicetoken` | Gets the service's own token from auth-v2 and keeps it fresh, for calls the service makes as itself | Cluster: startup error if no token can be obtained; process exit if the token expires without a refresh |
| `authn` | Verifies the token of every request with auth-v2's public keys → `*authn.Principal` | 401 |
| `authz` | Makes every route private by default; checks the caller's role against the permission map → access level | 403 (401 without a caller) |
| `authtest` | Throwaway keys and auth-v2-shaped tokens for services' own tests | — |

Module path `github.com/feedb2b/service-auth-go`, Go 1.23 or newer, one dependency (`github.com/golang-jwt/jwt/v5`).

---

## Installing (private repository)

The module lives in a private GitHub repository, so Go must be told not to use the public proxy for it, and needs Git credentials. Go modules have no registry: a version is a Git tag (`v0.1.0`).

**On a laptop (once):**

```bash
go env -w GOPRIVATE=github.com/feedb2b/*
```

```bash
git config --global url."git@github.com:".insteadOf "https://github.com/"
```

The first line makes Go fetch `github.com/feedb2b/...` straight from GitHub and skip the public checksum database. The second makes Go use your SSH key instead of HTTPS. Then, in a service:

```bash
go get github.com/feedb2b/service-auth-go@v0.1.0
```

**In GitHub Actions:** give the job a token that can read the repository (a fine-grained PAT or a GitHub App token, stored as a secret, e.g. `GO_MODULES_TOKEN`):

```yaml
- run: git config --global url."https://x-access-token:${{ secrets.GO_MODULES_TOKEN }}@github.com/".insteadOf "https://github.com/"
- run: go env -w GOPRIVATE=github.com/feedb2b/*
```

**In a Dockerfile:** pass the token as a BuildKit secret so it never ends up in an image layer:

```dockerfile
# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS builder
RUN apk add --no-cache git
ENV GOPRIVATE=github.com/feedb2b/*
WORKDIR /app
COPY go.mod go.sum ./
RUN --mount=type=secret,id=gh_token \
    git config --global url."https://x-access-token:$(cat /run/secrets/gh_token)@github.com/".insteadOf "https://github.com/" \
 && go mod download \
 && git config --global --unset url."https://x-access-token:$(cat /run/secrets/gh_token)@github.com/".insteadOf
COPY . .
RUN CGO_ENABLED=0 go build -o app .
```

```bash
docker build --secret id=gh_token,env=GH_TOKEN -t app .
```

Alternative without credentials in the build: run `go mod vendor` before `docker build` and build with `-mod=vendor`.

**Releasing a version:** tag the commit and push the tag. A published tag must never be moved or deleted; fix forward with the next version (`v0.1.1`). A bad version can be withdrawn with a `retract` line in `go.mod`. Stay on `v0.x` while the API settles; `v2.0.0` and later would change the import path to `…/service-auth-go/v2`.

---

## Usage

```go
package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os/signal"
	"syscall"

	"github.com/feedb2b/service-auth-go/authn"
	"github.com/feedb2b/service-auth-go/authz"
	"github.com/feedb2b/service-auth-go/servicetoken"
)

const (
	OrdersRead   authz.Permission = "orders:read"
	OrdersDelete authz.Permission = "orders:delete"
)

var permissions = authz.Map{
	OrdersRead:   {Admin: authz.All, ClientAdmin: authz.Company, Client: authz.Own, Integration: authz.Company, Microservice: authz.All},
	OrdersDelete: {Admin: authz.All, ClientAdmin: authz.Company, Client: authz.None, Integration: authz.None, Microservice: authz.None},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger := slog.Default() // the service's own logger (see "Logging")

	// Own token
	stCfg, err := servicetoken.ConfigFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	stCfg.Logger = logger
	st, err := servicetoken.Start(ctx, stCfg) // cluster: blocks for the first token
	if err != nil {
		log.Fatal(err) // a service that can't authenticate doesn't start
	}

	// Incoming tokens
	anCfg := authn.ConfigFromEnv()
	anCfg.Logger = logger
	a, err := authn.New(ctx, anCfg)
	if err != nil {
		log.Fatal(err)
	}

	// Permissions and routes
	z, err := authz.New(permissions, a)
	if err != nil {
		log.Fatal(err) // every map problem at once
	}
	r := z.Router(http.NewServeMux())
	r.HandleFunc("GET /orders", authz.Require(OrdersRead), listOrders)
	r.HandleFunc("DELETE /orders/{id}", authz.Require(OrdersDelete), deleteOrder)
	r.HandleFunc("GET /health", authz.Public(), health)
	r.Handle("POST /serviceAuth/token", authz.Public(), st.Handler())
	if err := z.Check(); err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{Addr: ":3000", Handler: a.Middleware(r)}
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func listOrders(w http.ResponseWriter, r *http.Request) {
	access := authz.AccessFrom(r.Context())
	p := access.Principal()
	switch access.Type() {
	case authz.All:
		// no filter
	case authz.Company:
		companyID, _ := p.CompanyID()
		_ = companyID // WHERE company_id = companyID
	case authz.Own:
		userID, _ := p.UserID()
		_ = userID // WHERE created_by = userID
	}
}
```

### Environment

| Variable | Package | Required | Notes |
|---|---|---|---|
| `NODE_ENV` | all | yes | `local` = laptop; anything else = cluster |
| `AUTH_SERVICE_URL`, `CLIENT_ID`, `CLIENT_SECRET` | servicetoken | yes | placeholders are fine locally |
| `SHADOW_TOKEN` | servicetoken | no | local only; any string becomes the token |
| `RETRY` | servicetoken | no | 0..10 extra attempts for the startup and manual fetch |
| `TOKEN_REFRESH_INTERVAL_SECONDS` | servicetoken | no | ≥ 60; default 95% of the token lifetime |
| `JWT_ISSUER`, `JWKS_URL` | authn | yes | `JWKS_URL`: `http(s)://…`, or a path / `file://` locally |
| `JWKS_REFRESH_INTERVAL_SECONDS` | authn | no | 300..86400, default 600 |

### Routes

- Register every route through `z.Router(mux)` with `authz.Require(permission)` or `authz.Public()`. Patterns are standard `ServeMux` patterns (`"GET /orders/{id}"`).
- `z.Check()` fails when a route names a permission that isn't in the map; unused permissions are logged as a warning.
- A route registered on the mux directly, bypassing the Router, is refused with 403 at request time (fail-closed).
- Wrap the Router in `a.Middleware(...)`: it removes forged identity headers, verifies the token once, and answers 401 for a bad token on every route, public ones included.

### WebSocket / socket.io handshake

The handshake doesn't go through the middleware; verify it yourself:

```go
p, err := a.VerifyRequest(r.Header) // same rules: Bearer, else the __Host-access_token cookie
if err != nil || p == nil || p.Kind() != "user" {
	// refuse the connection
}
// close the socket at p.ExpiresTime(); no per-message permission checks
```

`*authn.Error` carries the reason (`authn.ReasonExpired`, …): log it, never send it to the client.

### Logging

Every package takes a `*slog.Logger` (`Config.Logger`, or `authz.WithLogger`). To get the service's own log format, give it a logger whose handler writes that format; e.g. a service with its own JSON line format implements a small `slog.Handler` that formats records the same way, and passes `slog.New(handler)` to all three packages. Tokens and secrets are never logged: `*authn.Principal` and `servicetoken.Config` redact themselves when logged.

### Testing a service

```go
signer := authtest.NewSigner("urn:feedb2b:auth:test")
os.WriteFile(jwksPath, signer.JWKS(), 0o600)       // authn.Config{Env: "local", JWTIssuer: signer.Issuer, JWKSURL: jwksPath}
token := signer.Sign(authtest.User(12, 5, "client"))
expired := signer.SignFor(authtest.Microservice(3), -time.Minute)
odd := signer.Sign(authtest.User(1, 1, "client").With(map[string]any{"c_id": nil}))
```

---

## Development

```bash
go test -race ./...
```

`conformance_test.go` runs the shared fixtures in `testdata/conformance` (a copy of the spec's fixtures; or point `CONFORMANCE_DIR` elsewhere). Timing behaviour (refresh, backoff, cooldowns) is tested with `internal/core.FakeClock`. CI (`.github/workflows/ci.yaml`) runs gofmt, vet, the race tests on Go 1.23 and the latest Go, and `govulncheck`.
