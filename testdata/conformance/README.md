> **Copy for this repository.** The source of these fixtures is the shared service-auth spec (`services/plugins/conformance` today; a `service-auth-spec` repository later). Refresh this folder from there when the fixtures change; never edit it here. The private test keys and `generate.mjs` are not copied: the tests don't need them.

# Conformance fixtures

Shared test cases every service-auth plugin runs in its own test runner (spec: [../spec/SPEC.md](../spec/SPEC.md) §11). They contain no code to call: each file is data plus the expected result.

| File | What it checks |
| --- | --- |
| `keys/jwks.json` | The public key to verify with (file key source, local mode). |
| `keys/*-private.pem` | **Test-only** private keys, used by `generate.mjs`. `other-private.pem` is deliberately not in the JWKS. |
| `tokens.json` | 33 pre-signed tokens → expected principal fields or rejection reason; 3 cookie cases. |
| `service.json` | The reference service to build: config, permission map, three endpoints and what their handlers return. |
| `requests.json` | 25 HTTP requests against that service → expected status, headers, body, access context, visible identity headers. `{{token:<name>}}` refers to `tokens.json`. |
| `permission-maps.json` | 11 maps → expected validation errors and warnings, as `{permission, problem}`. |

Tokens are valid until 2100 (`exp` 4102444800) or expired since 2026-01-01; nothing depends on the current date otherwise. Behaviour that needs time to pass (refresh timing, backoff, cooldowns, the 5 s tolerance edge) isn't here: test it with a fake clock.

## Runners

| Implementation | Runner | Result |
| --- | --- | --- |
| NestJS | `nestjs/service-auth/src/conformance.spec.ts` (runs with `npm test`; or `CONFORMANCE_DIR`) | 72/72 pass |
| Go | `go/service-auth/conformance_test.go` (runs with `go test ./...`; or `CONFORMANCE_DIR`) | 72/72 pass |

## Regenerating

```bash
node generate.mjs
```

The keys in `keys/` are reused, so existing tokens stay byte-identical unless you delete the keys or change the claims. After a change, run every implementation's runner.
