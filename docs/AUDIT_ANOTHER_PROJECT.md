# Auditing another Compose project

The controls in `controls/` describe BlueForge's own lab. A **profile** points
the same runner at a Docker Compose project that lives somewhere else on the
machine: its containers, its networks, its images, its Git history.

A profile is a directory:

```text
profiles/payproof/
  environment.yaml      which Compose project, where its checkout is, its public listener
  controls/*.yaml       the controls for that project (same format as controls/)
  gitleaks.toml         secret-scan configuration for that project
  runs/                 evidence of each run (git-ignored)
  recorded/             results kept in Git for the worked example below
```

A profile can also carry detection rules for the project's logs and the
traffic that tests them: [DETECTION_EXERCISES.md](DETECTION_EXERCISES.md).

## Use

The project must be running.

```sh
docker compose ls                                   # find the project name
blueforge init --project shop --out profiles/shop --url https://127.0.0.1:8443/
$EDITOR profiles/shop/controls/10-baseline.yaml     # review, see below
blueforge verify --profile profiles/shop            # exit 0 only when every control passes
```

`init` reads the running containers and writes a baseline, not a description
of what it found. The baseline is the same one BlueForge holds its own lab to:

| Control | Check | Fails when |
|---|---|---|
| NET-001 | `docker_published_ports` | a service outside the list publishes a host port, or a port is bound to anything but loopback |
| NET-002 | `container_reachability` | a network that holds a data store can reach the Internet (probed from a throw-away container on that network, with a reachable probe beside it) |
| CTR-001 | `container_hardening` | a container runs as root, keeps capabilities, can gain privileges, has a writable root filesystem, shares a host namespace, has no memory or process limit, or mounts the Docker socket |
| DRF-001 | `compose_drift` | a running container no longer matches the Compose files |
| SVC-001 | `http_expect` | the listener lacks `X-Content-Type-Options: nosniff`, sends `X-Powered-By`, or accepts `TRACE` (only with `--url`) |
| TLS-001 | `tls_policy` | the listener offers a protocol older than TLS 1.2 or a weak cipher (only with an `https://` URL) |
| VUL-001 | `trivy_image` | an image in use has a HIGH or CRITICAL vulnerability with a published fix |
| SEC-001 | `gitleaks_scan` | a secret is in the Git history or the working tree |
| SEC-002 | `no_tracked_sensitive_files` | key material, `.env`, local secrets or Terraform state is tracked |

A first run is therefore expected to fail wherever the project is weaker than
the baseline. A control that cannot be generated is named, with the reason, at
the top of the generated file and on the terminal.

**Review before relying on it.** One value is copied from the observed state:
the published ports in NET-001. If the project publishes a port it should not,
the generated allowlist contains that port. Remove it. The other controls need
one decision each: is a failure a defect to fix, or an exception to write down
(`read_only_exempt` for CTR-001, a dated entry in the project's
`security/vuln-exceptions.yaml` for VUL-001).

What a run does to the audited project: it reads Docker state, starts
short-lived probe containers on the project's networks (all capabilities
dropped), sends the HTTP requests listed in SVC-001, and runs Trivy and
gitleaks. It does not write into the project's checkout.

## Worked example: PayProof

[PayProof](https://github.com/tranlynhathao/payproof) is a separate project
with its own Compose stack (a Spring Boot API and PostgreSQL). Its release
checks covered the application image. The profile in `profiles/payproof/` was
generated with:

```sh
blueforge init --project payproof --out profiles/payproof --url http://127.0.0.1:8080/
```

| Run | PayProof revision | Result |
|---|---|---|
| `20261224T103351Z-verify-payproof-08e09b` | `e8cf917`, the public release of 2026-12-13 | 6 pass, **2 fail** |
| `20261224T104412Z-verify-payproof-1e0b89` | `c781c5b`, with the fixes | 8 pass, 0 fail |

The two failures were real:

- **CTR-001.** The `app` container passed every item. The `db` container
  failed six: it started as root, kept the default capabilities, could gain
  privileges, had a writable root filesystem and had no memory or process
  limit.
- **VUL-001.** The application image had one CRITICAL entry with a published
  fix (`tomcat-embed-core`), eleven days after it had scanned clean. The
  PostgreSQL image, which PayProof never scanned, had 35 fixable HIGH or
  CRITICAL entries (33 distinct CVEs), 30 of them in the Go standard library
  inside `gosu`.

PayProof fixed both (its findings F-15 and F-16): the database container now
runs as `postgres` with the same limits as the application, is built from a
patched image without `gosu`, and the application moved to a Spring Boot
release with the fixed Tomcat. Its 38 JUnit tests and 39 black-box API tests
pass after the change, and the second run above passes all eight controls. Between
the two runs the profile changed in one place: VUL-001 names
`payproof-db:local`, the image PayProof now builds, where it named
`postgres:18-alpine`, and SEC-002 gained the
directories the secret scan skips (see below).

The first generated profile also produced one wrong failure, in the tool and
not in PayProof: SVC-001 sent `Accept: application/json` to an entry point
that serves a page and got `406`. The generated request now sends
`Accept: */*`. The run that showed it is not recorded.

A review of the generated files found a second defect of the tool: the secret
scan skipped whole directories (`target/`, `node_modules/` and others) while
SEC-002 forbade only the secrets directory in Git, so a file committed under
one of them would have been neither scanned nor reported. The generator now
writes both lists from one source and a test holds them equal.

`recorded/` holds `run.json` and `results.json` of both runs. The first was made while this feature was still uncommitted (its `blueforge_source` says so); the second by commit `a9e4d77`. They are the
runner's own redacted output; the evidence files they reference by hash stay
in `runs/`, which is not committed. To repeat the second run, check PayProof
out next to this repository (`project_root` in the profile is
`../../../payproof`), `make up` there, then
`blueforge verify --profile profiles/payproof`.

## Limits

- Compose projects on this machine only. A profile has `kind: local`; the AWS
  and host checks are not available to it.
- The baseline is general. It knows nothing about the application: no
  authorization, WAF, logging or detection control is generated, because
  those need the project's own routes, actors and log format. They can be
  written by hand in the same control file where the check type fits.
- `db_least_privilege`, `waf_corpus`, `log_correlation`, `log_hygiene` and
  `detection_rule_fires` are written for BlueForge's sample API (its tables,
  log format and tokens) and are not generated for a profile.
- NET-002 recognises a data store by its port (PostgreSQL, MySQL, Redis,
  MongoDB and a few more). A store on another port is probed only when its
  network is declared `internal`.
- One worked example. The generator has unit tests against synthetic
  `docker inspect` documents and has been run on one real project.
