# Nomad Andy

A job-level ACL proxy for [HashiCorp Nomad](https://www.nomadproject.io/).

Nomad ACLs stop at the namespace. Nomad Andy sits in front of Nomad and speaks the same HTTP API, so the stock `nomad` CLI, the Go/Python SDKs and CI integrations work unchanged. For every request it:

1. reads the caller's token (`X-Nomad-Token` or `Authorization: Bearer`) and validates it against the real Nomad,
2. works out which job the request touches and what it wants to do (read, submit, exec, ...),
3. checks that against the **rules you manage in the web UI** (default deny),
4. relays approved requests to Nomad using a privileged **proxy token**, filtering list responses so callers only see jobs they may access.

```
nomad CLI ──token──▶ :14646  Nomad Andy ──proxy token──▶ Nomad
                       │  rules (SQLite)
 browser ─────────────▶ :8080  admin UI + API  (sign in with a token that holds policy-team-admin)
```

## Quick start

```sh
cp .env.example .env     # set NOMAD_ADDR and NOMAD_PROXY_TOKEN
make build               # builds the UI, embeds it, builds bin/nomad-andy
./bin/nomad-andy
```

Then open <http://localhost:8080>, sign in with a Nomad token that has the admin policy, and create rules.
Point your clients at the proxy port:

```sh
export NOMAD_ADDR=http://<host>:14646
export NOMAD_TOKEN=<a normal Nomad token>
nomad job status
```

Docker: `docker build -t nomad-andy . && docker run --env-file .env -p 14646:14646 -p 8080:8080 -v andy-data:/data nomad-andy`

## Configuration

Environment variables (a `.env` file in the working directory is also read).

| Variable | Default | Description |
| --- | --- | --- |
| `NOMAD_ADDR` | `http://127.0.0.1:4646` | Real Nomad address |
| `NOMAD_PROXY_TOKEN` | required | Token used to relay requests (see below) |
| `NOMAD_CACERT`, `NOMAD_SKIP_VERIFY` | | TLS settings for the Nomad connection |
| `ANDY_PROXY_ADDR` | `:14646` | Listener for the Nomad-compatible API (`/v1/*` only) |
| `ANDY_ADMIN_ADDR` | `:8080` | Listener for the admin UI and API (`/` and `/api/*` only). Must differ from the proxy address |
| `ANDY_ADMIN_POLICY` | `policy-team-admin` | A token must carry this policy (directly or through a role) to sign in to the UI |
| `ANDY_ALLOW_MANAGEMENT` | `false` | Also admit management tokens to the UI |
| `ANDY_PROXY_TLS_CERT/KEY`, `ANDY_ADMIN_TLS_CERT/KEY` | | Optional TLS per listener |
| `ANDY_DATA_DIR` | `./data` | SQLite database (rules and audit log) |
| `ANDY_SESSION_SECRET` | random | Signs session cookies; set it so sessions survive restarts |
| `ANDY_SESSION_TTL` | `12h` | Admin session lifetime |
| `ANDY_TOKEN_CACHE_TTL` | `15s` | How long a validated client token is cached. This bounds how long a revoked token keeps working |
| `ANDY_AUDIT_RETAIN` | `200000` | Audit rows kept |
| `ANDY_ENV_LABEL` | empty | Text of the environment pill in the admin nav. Empty hides the pill |
| `ANDY_ENV_COLOR` | `#f59e0b` | Hex color of that pill (`#f59e0b` or `f59e0b`) |

Variables were previously named `HANDY_*`. Those names still work as a fallback, but Nomad Andy logs a warning for each one; rename them to `ANDY_*`.

Bind the admin port to a private interface if needed, e.g. `ANDY_ADMIN_ADDR=127.0.0.1:8080`.

### The proxy token

`NOMAD_PROXY_TOKEN` is the credential that actually talks to Nomad on behalf of approved callers, so it needs access to everything the proxy may relay. **Use a management token.** The proxy never hands it to clients. Nomad only lets management tokens read ACL roles, policies and token lists, which Nomad Andy needs to expand a caller's roles into policies and to populate the pickers in the rule editor.

A scoped token is possible if you do not use ACL roles and accept that the editor's pickers fall back to free text, but it must then grant write access to every namespace and the `alloc-exec`, `alloc-lifecycle`, `read-logs`, `read-fs`, `dispatch-job` and `scale-job` capabilities:

```hcl
namespace "*" {
  policy       = "write"
  capabilities = ["alloc-exec", "alloc-lifecycle", "read-logs", "read-fs", "dispatch-job", "scale-job"]
}
```

Because it sees every job, **protect the proxy and its database like you would a management token.** Run the admin port on a private interface.

## Rules

A rule is **allow** or **deny** for:

- **who**: a Nomad policy, a Nomad role, one token (accessor ID) or any token,
- **where**: a namespace (or `*`) and a **job ID glob** (`payments-*`; `*` matches any characters),
- **what**: capabilities `list-jobs`, `read-job`, `submit-job`, `dispatch-job`, `scale-job`, `read-logs`, `read-fs`, `alloc-exec`, `alloc-lifecycle`.

Evaluation: any matching enabled **deny** wins; otherwise any matching **allow** grants; otherwise denied. Dispatch and periodic children (`parent/dispatch-...`) are covered by rules for their parent. Management tokens get no special treatment on the proxy (they need rules like any other token).

Use the **Access tester** to see exactly how a request is classified and which rule decides it, and the **Audit log** to see every decision.

## What the proxy relays

Everything else is denied (403).

| Area | Endpoints | Capability |
| --- | --- | --- |
| Job list | `GET /v1/jobs` | `list-jobs` (response filtered per job) |
| Job read | `GET /v1/job/:id` and `/versions /summary /allocations /evaluations /deployments /deployment /submission`, `GET .../scale` | `read-job` |
| Job write | `POST /v1/jobs`, `POST /v1/job/:id`, `/plan`, `/evaluate`, `/revert`, `/stable`, `/periodic/force`, `DELETE /v1/job/:id` | `submit-job` (job ID taken from the request body is checked too) |
| Dispatch / scale | `POST .../dispatch`, `POST .../scale` | `dispatch-job`, `scale-job` |
| Allocations | `GET /v1/allocations` (filtered), `GET /v1/allocation/:id`, `.../services`, `/v1/client/allocation/:id/stats|checks` | `read-job` |
| | `POST /v1/allocation/:id/stop`, `/v1/client/allocation/:id/restart|signal` | `alloc-lifecycle` |
| | `GET /v1/client/allocation/:id/exec` (websocket) | `alloc-exec` |
| Logs and files | `/v1/client/fs/logs/:alloc` | `read-logs` |
| | `/v1/client/fs/stream|cat|readat|ls|stat/:alloc` | `read-fs` |
| Evaluations / deployments | list endpoints (filtered), `GET /v1/evaluation/:id[/allocations]`, `GET /v1/deployment/:id`, deployment `fail|pause|promote|allocation-health` | `read-job` (writes: `submit-job`) |
| Events | `GET /v1/event/stream` | frames filtered to job-scoped topics (`Job`, `Evaluation`, `Allocation`, `Deployment`) the caller may `read-job` |
| Misc | `/v1/status/leader`, `/v1/regions`, `/v1/jobs/parse`, `/v1/validate/job`, `/v1/namespaces` (filtered), `/v1/namespace/:name` | any allow rule |
| Self | `GET /v1/acl/token/self`, sanitized `GET /v1/agent/self` | always / any allow rule |

Allocation, evaluation and deployment IDs are resolved to their job through Nomad (cached) before the check. Requests with `namespace=*` are only accepted on list endpoints.

Not supported (always denied): nodes, ACL management, operator, variables, volumes, scaling policies, search, and other endpoints. Nomad's own `/ui` is not proxied.

## Admin sign-in

The UI asks for a Nomad token. The backend validates it with Nomad, expands its roles, and admits it only if `ANDY_ADMIN_POLICY` is among its policies. The token stays on the server; the browser receives a signed, `HttpOnly`, `SameSite=Strict` session cookie. Sessions are revalidated against Nomad every minute, mutating calls require a CSRF header, and failed logins are rate limited.

## Development

```sh
go test ./...                 # unit tests (classifier, rule engine)
go run ./cmd/nomad-andy      # backend
cd web && npm run dev         # UI on :5173, proxies /api to :8080
make build                    # production binary with embedded UI
```

Layout: `cmd/nomad-andy` (entrypoint), `internal/{config,db,nomad,classify,rules,authz,proxy,admin,audit,webui}`, `web/` (React, Vite, Tailwind).
