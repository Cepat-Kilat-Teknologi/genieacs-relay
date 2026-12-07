# genieacs-relay - TR-069 CPE Adapter

## Overview

REST API adapter between isp-agent Temporal workflows and **GenieACS** (TR-069
ACS server). Translates HTTP calls into GenieACS NBI tasks with async worker
pool for slow WLAN provisioning. Powers all 7 CPE workflows in isp-agent.

- **Module:** `github.com/Cepat-Kilat-Teknologi/genieacs-relay`
- **Go:** 1.26.6
- **Router:** chi v5 (deliberate framework mix, NOT Fiber)
- **Logger:** zap (structured JSON)
- **Layout:** flat: all source in `package main`, no `internal/` or `cmd/`
- **Entry:** `main.go` → `runServer(":8080")`
- **Version:** v2.2.1 (latest tagged release)

## Architecture

```
isp-agent (Temporal worker) → HTTP /api/v1/genieacs/* → genieacs-relay → GenieACS NBI → TR-069 devices
```

Tier 4 core adapter. 40+ endpoints covering WLAN CRUD, device capability,
optical health, DHCP, reboot, and factory reset operations. Real-device
verified on ZTE F670L.

## Build / Test / Lint

```bash
go test -race -coverprofile=coverage.out $(go list ./... | grep -v /docs)
go tool cover -func=coverage.out | tail -5
golangci-lint run --timeout=5m
govulncheck ./...

# Hot reload
air -c .air.toml

# Swagger regenerate
swag init -g main.go -o docs/
```

Coverage: 100% statement coverage. Tests use httptest + testify (`require`,
`assert`). Table-driven with `t.Run()` subtests. Timeout tests use
`newExpiringCtx()` (`common_test.go`) and call `expire()` from the mock
upstream instead of a short `context.WithTimeout`, so the deadline cannot fire
during the device lookup under load.

## Middleware Chain (order matters)

```
RequestID → requestIDMiddleware → apiVersionHeaders →
structuredLogger → metrics → audit → Recoverer
  └─ per-route /api/v1/genieacs: apiKeyAuth → idempotency
```

Key invariants:
- `requestIDMiddleware` MUST run before anything that logs
- `metricsMiddleware` reads `chi.RouteContext`: must run after route resolution
- Idempotency caches only status < 500 (retries re-execute on server errors)

## Config Loading

Uses raw `os.Getenv` with defaults: does NOT auto-load `.env`. When running
via overmind, env comes from `.overmind.env`. For standalone, export vars or
use a wrapper script.

## Ldflags

```bash
go build -ldflags "-X main.version=<semver> -X main.commit=<sha> -X main.buildTs=<iso8601>"
```

Variable names MUST be **lowercase** (`main.version`, not `main.Version`).
Go silently ignores `-X` for non-existent symbols, uppercase produces a
binary reporting `"dev"/"none"` with no error.

## Gotchas

- **Factory-reset upstream blocker**: GenieACS `PeriodicInformTime` write
  conflict blocks post-reset device wake. Not a relay bug, needs
  genieacs-stack fix.
- **HTTP 202**: GenieACS NBI returns 202 for `?connection_request` tasks,
  not 200. Handlers accept `status < 400` as success.
- **CORS**: defaults to `localhost:3000` in production. Set
  `CORS_ALLOWED_ORIGINS` for other origins.

## Reference docs

- `ARCHITECTURE.md` - full architecture
- `docs/AGENT_REFERENCE.md` - Module Map, Key Patterns, API Routes, Environment, Cross-cutting
- `docs/INDEX.md` - index of all docs
