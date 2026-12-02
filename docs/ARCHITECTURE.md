# Architecture, trust boundaries and threat model

## Components

| Component | Implementation | Runs as | Networks |
|---|---|---|---|
| Edge | Nginx 1.30.8 + ModSecurity 3.0.17 + OWASP CRS 4.31.0 (official CRS image, pinned by digest, OS packages patched at build) | UID 101, no capabilities | `edge_net` (published), `app_net` |
| Workload | `workloads/sample-api` (Go, distroless static) implementing `docs/WORKLOAD_CONTRACT.md` | UID 65532, read-only root FS | `app_net`, `data_net` |
| Database | PostgreSQL 18 (Alpine, pinned by digest), schema owner `bf_admin`, runtime role `bf_app` | UID 70, read-only root FS | `data_net` |
| Control runner | `blueforge` Python CLI, runs outside the stack | operator | host |

```mermaid
flowchart LR
    C["Client"] -- "HTTPS 8443 (local: 127.0.0.1)" --> E
    subgraph edge_net
      E["Edge: Nginx + ModSecurity/CRS<br/>TLS 1.2/1.3, request ID, WAF"]
    end
    subgraph app_net ["app_net (internal: no egress)"]
      E -- "HTTP 8080<br/>X-Request-ID" --> A["sample-api<br/>authn, object-level authz"]
    end
    subgraph data_net ["data_net (internal: no egress)"]
      A -- "5432, role bf_app" --> D[("PostgreSQL")]
    end
    E -. "JSON access + ModSecurity audit (stdout)" .-> L["Log pipeline<br/>local: Docker logs<br/>AWS: CloudWatch Logs"]
    A -. "JSON security events (stdout)" .-> L
    R["blueforge runner"] -- "probes, scans, drills" --> E
    R -. reads .-> L
```

## Trust boundaries

| # | Boundary | What crosses it | Enforced by | Verified by |
|---|---|---|---|---|
| TB1 | Internet / client → edge | Untrusted HTTPS requests | TLS policy, WAF, route allowlist, body/header limits, rate limit | TLS-001, WAF-001, SVC-001, NET-001 |
| TB2 | Edge → API | Requests that passed the WAF, plus the edge-assigned request ID | Internal network; API authenticates every request and authorizes every object | SVC-002, LOG-001, NET-002 |
| TB3 | API → database | Parameterized SQL as `bf_app` | Separate network, least-privilege role | IAM-101, NET-002 |
| TB4 | Containers → host | Process privileges | Non-root, `cap_drop: ALL`, `no-new-privileges`, read-only root FS (EXC-001 for the edge), resource limits, no sensitive mounts | CTR-001, DRF-001 |
| TB5 | Repository → running system | Code, configuration, secrets | Pinned digests, secrets only in git-ignored files, scanners | SEC-001, SEC-002, VUL-001, VUL-002 |
| TB6 | Workload → logs → people | Security events | Fixed log schema, credential exclusion | LOG-002 |

## Threat model (STRIDE, top items for this scope)

| Threat | Example against this system | Mitigation | Control / evidence | Residual |
|---|---|---|---|---|
| Spoofing | Request with a stolen or guessed bearer token | Random 32-byte tokens, constant-time hash comparison, revocation (drill B) | SVC-002, drill B | Static tokens for the lab; no expiry. PayProof covers real auth |
| Spoofing | Client forges `X-Request-ID` to poison investigation | Edge overwrites the header | SVC-001 "client request ID is not trusted" | – |
| Tampering | Injection through the transfer memo | Parameterized SQL, length and UTF-8 validation, CRS PL1+PL2 (memo: PL1 only) | WAF-001, `main_test.go` | WAF-TUNE-001 exclusion; output encoding is a consumer's duty |
| Tampering | Compromised API alters ownership or deletes ledger rows | `bf_app` cannot update `owner_id`, delete, truncate or alter schema | IAM-101 | Can still update balances (needed for transfers) |
| Repudiation | Actor denies enumerating accounts | Every authz decision logged with actor, resource, reason and request ID | LOG-001, DET-001 | Local logs live on the host; AWS ships them off-host |
| Information disclosure | Object enumeration (BOLA) | Owner check per object; same 404 for foreign and missing IDs | SVC-002, DET-001, drill B | – |
| Information disclosure | Credentials in logs | Logging schema excludes tokens, bodies, query strings | LOG-002 | Only tested with the canary patterns listed |
| Denial of service | Request flood on the API | Per-IP rate limit (20 r/s, burst 40), body limits, container memory/PID limits | Configuration; not load-tested | No load test; single host |
| Elevation of privilege | Container escape via capabilities or Docker socket | No capabilities, no privileged mode, no host namespaces or socket | CTR-001, negative fixture | Kernel vulnerabilities out of scope |
| Elevation of privilege | Lateral move edge → database | Edge not on `data_net` | NET-002 (probe from `app_net` cannot reach `db:5432`) | Single host: host compromise defeats network separation |

## Design decisions

1. **Single host, network segmentation by Docker internal networks.** Cheap,
   understandable and verifiable in a short project. It does not survive a
   host compromise; the AWS design adds security-group and IAM boundaries
   around the host, not between containers.
2. **Request ID generated at the edge, used as the ModSecurity transaction
   ID.** One identifier finds the access log line, the WAF audit record and
   the API events for a request. Trusting a client ID would let an attacker
   collide or forge entries.
3. **Exclude audit-log part B (request headers).** libmodsecurity v3 cannot
   redact the `Authorization` header, so headers would put bearer tokens into
   the log pipeline. The URI, method and matched data still come from the
   remaining parts, and headers are correlated through the access log.
4. **Object-level authorization in the API, not the WAF.** The WAF cannot know
   ownership; the corpus contains a foreign-account request that the WAF must
   pass so the API can deny it.
5. **Behavioural verification over configuration review.** Network checks
   connect from probe containers; database privileges are attempted as the
   real role; the WAF is judged on traffic. Configuration files are evidence
   of intent, not of effect (OBS-001 shows why).
6. **Controls are data, checks are code.** YAML control files choose from a
   fixed registry of check types and cannot carry commands, so adding a new
   kind of check is a reviewed code change.

## Known limitations

- Local only until the AWS stage is authorized (`docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md`).
- `edge_net` is a normal bridge network so the port can be published; the edge
  container therefore has outbound Internet access locally. In AWS the
  security group's egress rules restrict it.
- On OrbStack the Mac host can route to container IPs directly; this is a
  property of the local runtime and is not used by any control.
- Detection locally is evaluated by the BlueForge engine over Docker logs;
  latency numbers from local drills say nothing about CloudWatch.
- The WAF corpus is small and hand-written (see WAF_TUNING.md).
