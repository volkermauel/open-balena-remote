# Security review — open-balena-remote (2026-08-17)

Scope: internet-exposed `remote.<hostname>` service (this container), as deployed
behind Traefik on the open-balena k8s stack. Reviewed the full request path:
`ingress → pod :10000 (express) → /s/<token> muxing proxy → ttyd/websockify/tunnel`.

## Findings & resolutions

| # | Severity | Finding | Resolution |
|---|----------|---------|------------|
| 1 | **critical** | RCE: `apiKey` query param was substituted into a shell string executed by `execSync` (`balena login --token <attacker>`); container ran as root | All child processes now use explicit ARGV arrays (`execFileSync`/`spawn`, never a shell). Regression tests assert injection payloads (`;`, `$()`) never execute. Image drops to `USER node`. |
| 2 | **critical** | RCE path 2: `container`/`username` query params flowed into `connect-ssh.sh` unquoted → shell injection in the ttyd-spawned shell | Strict whitelist `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` validated in the app *and* in the script (fail closed); all script variables quoted; `exec ssh` with args. |
| 3 | **high** | Container ran as root; pod `privileged: true` + `SYS_ADMIN` | Image: `USER node`. Chart: unprivileged securityContext, drop ALL caps (separate chart commit). |
| 4 | **high** | No rate limiting / session cap on the unauthenticated initial handler → credential brute force, port & /tmp exhaustion; session dirs leaked on error paths | Per-IP fixed-window limiter (`RATE_LIMIT_PER_MIN`, default 10/min), global cap (`MAX_SESSIONS`, default 64), full cleanup of half-created sessions on error. |
| 5 | **high** | Guessable session IDs (`uuid.v1`, time+MAC) + `/endSession?sessionID=` allowed killing arbitrary sessions | `uuid.v4` session IDs; unknown ID → 404 (previously hung). |
| 6 | **medium** | Hardcoded fallback `COOKIE_SECRET` in source | Random ephemeral secret + loud warning if env unset (deployment already supplies a strong value via secret). |
| 7 | **medium** | `express-session ≥1.18` crash (fixed earlier, `a9eac08`); dependency semver floats; no lockfile; `uuid < 11.1.1` advisory | `package-lock.json` committed, `npm ci --omit=dev` in image (no build-time drift), deps pinned to current (express 4.21, http-proxy-middleware 2.0.7, uuid 11), `npm audit --audit-level=high` gate in CI. |
| 8 | **medium** | Tunnel/server start failures never detected (`waitPort` returns `{open}`, not boolean — timeout "succeeded") — latent upstream bug that masked broken sessions | Check `portOpen.open`; proper 502 + session cleanup. |
| 9 | **low** | Secrets (`jwt`, `apiKey`, `privateKey`) travel in URLs (admin-UI design); could leak via Referrer headers | `Referrer-Policy: no-referrer` + `X-Content-Type-Options: nosniff` on all responses; `Cache-Control: no-store` on session pages. Residual: URLs still hit Traefik access logs — acceptable for a single-admin deployment; switch admin UI to POST/headers to eliminate. |
| 10 | **low** | Error handler leaked status 200 on failures; no status codes | Proper 400/429/500/502 semantics; generic messages (no internals). |
| 11 | **high** | **Unauthenticated SSRF via WS-upgrade Origin/Host fallback** (internal security audit, 2026-10): raw websocket upgrade requests bypass the express middleware chain, so `req.protocol` is undefined inside the proxy router. The router's no-session fallback returned the attacker-supplied `Origin` (or `Host`) header as the upstream target. http-proxy established the outbound TCP connection to the attacker-chosen `scheme://host:port` before `onProxyReqWs` fired, so the previous "downgrade" mitigation did not prevent the network-level connection. An unauthenticated external attacker could pivot from `remote.<hostname>` to internal-only hosts (verified externally: an internal UniFi console on a private DC address, unreachable directly from the internet, was reachable through the pod and its response relayed back) and relay responses back. | Router now throws `"Proxy called without a valid session"` for all unauthenticated requests (HTTP and WS upgrades), never reflecting attacker headers. Safe for WS upgrades because http-proxy-middleware >= 2.0.12 wraps the router call in try/catch inside `handleUpgrade` — the error is emitted as a proxy `error` event and the client socket is destroyed. (On HPM < 2.0.12 a throw would crash the process via unhandled rejection; `package-lock.json` pins >= 2.0.12 and the image builds with `npm ci`.) Regression tests assert a canary server never receives a TCP connection when its address is supplied via Origin or Host on an unauthenticated WS upgrade. |

## What is intentionally still true (design)

- The initial handler is **unauthenticated**; the balena `apiKey`/`jwt` in the query
  *is* the credential and is validated by `balena login` / tunnel attempts against
  the openBalena API. Rate limiting bounds brute force.
- The `/s/<uuid-v4>/` path token is a bearer secret for the session (6h max).
  Anyone with the token can use the tunnel — same trust model as upstream.
- iframe embedding from the admin UI requires permissive frame policy — no
  `X-Frame-Options`/`frame-ancestors` by design.
- Sessions are in-memory (single replica); pod restart drops all sessions.

## Network exposure (cluster side)

- Only Traefik (ingress namespace) may reach the pod (NetworkPolicy); only
  `remote.<hostname>` → `:10000` is routed publicly; 10001-10009 pod-internal.
- Egress: pod may reach `api.<hostname>`/`tunnel.<hostname>`:443 only.

## Test suite (`node --test test/`)

22 tests: input validation (uuid/port/username/container/protocol/ttl), path-token
regex & stripping, rate limiter windows, v4 session IDs + memorystore cookie shape,
HTTP integration against a stubbed CLI (`BALENA_BIN=/bin/echo`): 400s for malicious
inputs, 429 after limit, 404 for unknown endSession, error iframe on invalid proxy
tokens, **RCE regression tests** asserting `; touch /tmp/marker` / `$(touch …)`
payloads via `apiKey`/`port`/`username`/`container` never execute, and **SSRF
regression tests** (F101) asserting an unauthenticated WS-upgrade with an
attacker-supplied Origin/Host never causes an outbound TCP connection to that
target.
