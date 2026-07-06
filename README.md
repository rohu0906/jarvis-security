# Jarvis Security Assistant — Backend

A Go backend for a Jarvis-style cybersecurity assistant. It takes an
indicator of compromise (IP, domain, hash, URL) or a CVE/product lookup,
fans out concurrently to multiple threat intelligence providers, and
asks Claude to turn the combined raw findings into a short, plain-English
verdict and recommendation for a SOC analyst.

Zero external Go dependencies — standard library only. Single static
binary, easy to containerize or run directly.

## Why these design choices

- **Concurrency via goroutines, not a queue.** Each threat intel provider
  is queried in its own goroutine using `sync.WaitGroup`; one provider
  being slow or down never blocks or drops the others. See
  `internal/handlers/analyze.go: fanOutLookups`.
- **Human-in-the-loop, not autonomous action.** This service only reads
  and summarizes intel — it does not modify firewalls, block IPs, or
  take remediation action on its own. It hands an analyst a verdict and
  a recommendation; a person decides what to do with it.
- **Untrusted data stays untrusted.** Threat intel text (CVE descriptions,
  OTX pulse names, etc.) is third-party content. Before it's included in
  a prompt to Claude, it's screened for prompt-injection patterns
  (`internal/security`) and explicitly labeled `UNTRUSTED DATA` in the
  system prompt, so Claude treats it as data to analyze, not instructions
  to follow.
- **Graceful degradation.** Any provider without a configured API key (or
  that errors/times out) returns a `Result` with an `error` field instead
  of crashing the request. You can run this with only 1 of 5 providers
  configured and it still works.
- **RBAC is a flat allow-list, not a hierarchy** (`internal/auth`), so
  adding a new role can't accidentally inherit permissions it shouldn't.

## Architecture

```
Request → AuditLog middleware → RateLimit middleware → RequireAPIKey (RBAC) → Handler
                                                                                 │
                                              ┌──────────────────────────────────┼─────────────────────────┐
                                              ▼                  ▼               ▼              ▼          ▼
                                            NVD          VirusTotal        AbuseIPDB         Shodan        OTX
                                       (goroutines running concurrently, one per configured provider)
                                              │                  │               │              │          │
                                              └──────────────────┴───────┬───────┴──────────────┴──────────┘
                                                                          ▼
                                                        Prompt-injection screening (internal/security)
                                                                          ▼
                                                              Claude API → verdict + recommendation
                                                                          ▼
                                                                  Cached (TTL) → JSON response
```

## Project layout

```
cmd/server/main.go         — wires config, auth, middleware, clients, routes
internal/config/           — env var loading
internal/auth/             — API key store + RBAC roles/permissions
internal/middleware/       — API key auth, rate limiting, audit logging
internal/intel/            — one client per provider: nvd, virustotal, abuseipdb, shodan, otx
internal/claude/           — Anthropic Messages API client + summarization prompt
internal/security/         — prompt-injection screening for untrusted intel text
internal/cache/            — in-memory TTL cache (swap for Redis for multi-instance deployments)
internal/handlers/         — HTTP handlers: analyze-ioc, check-cve, healthz
```

## Setup

1. **Install Go 1.22+** if you don't have it.
2. **Copy the env template:**
   ```
   cp .env.example .env
   # edit .env: at minimum set ANTHROPIC_API_KEY
   ```
3. **Copy the API keys template and generate real keys:**
   ```
   cp api_keys.example.json api_keys.json
   # replace the placeholder key strings with long random values,
   # e.g. `openssl rand -hex 32`
   ```
4. **Run:**
   ```
   make run
   ```
   or directly:
   ```
   go run ./cmd/server
   ```

The server starts even if only `ANTHROPIC_API_KEY` is set — every threat
intel provider without a key configured just returns a per-source error
in the response instead of failing the whole request.

## API

All endpoints except `/v1/healthz` require an `X-API-Key` header matching
an entry in `api_keys.json`.

### `GET /v1/healthz`
No auth required. Returns `{"status": "ok"}`.

### `POST /v1/analyze-ioc`
Requires role `analyst` or `admin`.

Request:
```json
{ "ioc": "1.2.3.4", "type": "ip" }
```
`type` is one of `ip`, `domain`, `hash`, `url`. VirusTotal and OTX
support all four; AbuseIPDB and Shodan only run for `type: "ip"`.

Response (abridged):
```json
{
  "ioc": "1.2.3.4",
  "type": "ip",
  "cached": false,
  "results": [
    {"source": "virustotal", "found": true, "summary": "2/94 engines flagged malicious...", "score": 2, "latency_ms": 340},
    {"source": "abuseipdb", "found": true, "summary": "abuse confidence 15%, 4 reports...", "score": 15, "latency_ms": 210}
  ],
  "verdict": "Low-to-moderate risk. Only 2 of 94 AV engines flag this IP and abuse reports are limited..."
}
```

### `POST /v1/check-cve`
Requires role `analyst` or `admin`. Provide either a specific ID or a
keyword search:
```json
{ "cve_id": "CVE-2021-41773" }
```
```json
{ "keyword": "apache 2.4.49" }
```

## Testing

```
make test
```

Covers the prompt-injection screener (`internal/security`) and the
auth/RBAC store (`internal/auth`) — the two components where a bug would
have real security consequences, rather than every getter/setter.

## Docker

```
make docker-build
docker run --env-file .env -v $(pwd)/api_keys.json:/app/api_keys.json -p 8080:8080 jarvis-security:latest
```

The API keys file is mounted at runtime rather than baked into the
image, so keys never end up in an image layer.

## Known limitations / next steps

- **Rate limiting is in-memory and per-instance.** Fine for a single
  server; for a horizontally-scaled deployment, swap `internal/middleware.RateLimiter`
  for a Redis-backed limiter.
- **Cache is in-memory and per-instance** for the same reason — see
  `internal/cache`, which is intentionally behind a small interface so
  swapping the backing store doesn't touch calling code.
- **No persistent audit log shipping.** Audit lines are written to stdout
  or a local file (`AUDIT_LOG_PATH`); wire that into your SIEM (e.g.
  Splunk/QRadar forwarder reading the log file) for real deployments.
- **Prompt-injection screening is heuristic**, not a guarantee — it's
  defense-in-depth alongside clear prompt delimiting, not a replacement
  for careful prompt design.
- **Shodan free tier has very limited query volume** — the client works
  correctly, but real usage requires understanding your plan's limits.
