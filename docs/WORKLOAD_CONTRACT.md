# Workload contract (v1)

BlueForge deploys, protects and verifies **one HTTP workload container**. Any
image that meets this contract can replace the bundled `workloads/sample-api`
without changes to the edge, Compose, Terraform or the control runner. The
contract is written for the sample API first and for a future PayProof API
release second; PayProof is not required for BlueForge to run.

| Item | Requirement | Sample API |
|---|---|---|
| Image format | OCI image referenced **by digest** in any deployment that produces evidence | `blueforge/sample-api` built from `workloads/sample-api/Dockerfile` |
| CPU architecture | `linux/amd64` is required for the AWS target (x86-64 EC2). `linux/arm64` is used locally on Apple Silicon. Build both with `docker buildx --platform`; never assume an image built on the Mac runs on the EC2 host | both built and executed (amd64 under emulation), see README "Architecture check" |
| User | Non-root numeric UID; must start with `cap_drop: ALL`, `no-new-privileges` and a **read-only root filesystem** (writable `/tmp` tmpfs may be requested) | UID 65532, distroless static |
| Port | Plain HTTP on **8080** inside the container network. TLS terminates at the edge; the port is never published on the host | `BF_PORT` (default 8080) |
| Liveness | `GET /healthz` → `200` with no dependency checks | yes |
| Readiness | `GET /readyz` → `200` when dependencies are reachable, `503` otherwise. The edge does **not** route `/readyz` (SVC-001 checks this) | yes |
| Container health probe | The image provides an exec probe that needs no shell, or BlueForge's Compose file is updated to a probe the image supports | `/sample-api -healthcheck` (calls `/readyz`) |
| Public routes | Only paths under `/api/v1/` and `/healthz` are proxied. Methods: `GET`, `HEAD`, `POST` | |
| Request size | Bodies ≤ 16 KiB, headers ≤ 8 KiB per line (edge limits) | 4 KiB body limit in the API |
| Configuration | Environment variables. Secrets **only as files** referenced by `*_FILE` variables; never as plain environment values | `BF_DB_PASSWORD_FILE`, `BF_TOKENS_FILE` |
| Database | PostgreSQL reachable as host `db:5432` on the internal data network, with a dedicated least-privilege role | role `bf_app` (IAM-101) |
| Shutdown | Exit cleanly within 10 s of `SIGTERM` | `http.Server.Shutdown` with a 10 s timeout |
| Resources | Must run within 128 MiB memory and 64 PIDs | Compose limits |

## Request ID

1. The edge generates a 32-hex-character ID (`$request_id`) for every request
   and sends it to the workload as `X-Request-ID`. A client-supplied
   `X-Request-ID` is **overwritten**, so IDs cannot be forged into logs
   (SVC-001 tests this).
2. The same ID is the ModSecurity transaction ID and is returned to the
   client in the `X-Request-ID` response header, including on WAF blocks.
3. The workload must log it as `request_id` and must not replace it. If the
   header is missing or malformed (e.g. direct internal calls), the workload
   generates its own ID with a recognizable prefix (`internal-`).

## Log schema

One JSON object per line on stdout. Required fields for every event:

| Field | Type | Notes |
|---|---|---|
| `ts` | RFC 3339 UTC timestamp | |
| `event_type` | string | see below |
| `service` | string | e.g. `sample-api` |
| `request_id` | string | from `X-Request-ID` |

Security events additionally carry:

| Field | Meaning |
|---|---|
| `actor` | Pseudonymous principal (`usr_<name>`); never an e-mail address or phone number |
| `action` | Operation attempted, e.g. `account.read`, `transfer.create` |
| `resource` | Opaque object ID the action targeted |
| `result` | `allow` or `deny` |
| `reason` | Machine-readable reason code, e.g. `not_owner`, `insufficient_funds`, `idempotency_key_reused` |

Event types the detections depend on: `authn.failed`, `authz.denied`,
`authz.allowed`, `transfer.completed`, `transfer.rejected`, `http.access`.
`DET-APP-001` matches `event_type = "authz.denied"` grouped by `actor`; a
replacement workload must emit the same event for object-level denials.

## Never logged

Passwords, bearer tokens, `Authorization` / `Cookie` headers, private keys,
request bodies, free-text transfer memos, query strings, and personal data
beyond the pseudonymous actor ID. LOG-002 sends real tokens and a random
password-shaped canary and fails if any appears in any service log.

## Acceptance for a replacement image

A new image is accepted when, with its digest pinned in the deployment, these
controls pass in the target environment: NET-001, NET-002, CTR-001, SVC-001,
SVC-002 (paths adapted to the new API), LOG-001, LOG-002, DET-001, VUL-001.
