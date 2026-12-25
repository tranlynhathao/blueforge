# Findings register

Workflow: discovery → validation → severity → risk context → remediation →
retest → closure or documented exception. A finding is closed only by a
retest run that is committed under `evidence/runs/`.

## FND-001: fixable HIGH vulnerabilities in the edge base image

| | |
|---|---|
| Status | **Closed** (retest passed) |
| Discovered by | VUL-001 (Trivy 0.76.2 image scan), run `20261202T151819Z-verify-local-22c14d`, commit `4248f61` |
| Asset | `blueforge/edge:local`, built from `owasp/modsecurity-crs:nginx-alpine@sha256:1c939a52…` (Alpine 3.24.4) |
| Counts before | CRITICAL 0, HIGH 9, MEDIUM 9, LOW 6 |
| HIGH items | CVE-2026-140044 (busybox, busybox-binsh, ssl_client 1.37.0-r31 → r32); CVE-2026-107494 and CVE-2026-124709 (openssl, libssl3, libcrypto3 3.5.9-r1 → 3.5.10-r0) |
| Validation | `apk version -l "<"` inside the image listed the same six packages with newer builds available, confirming the scanner result was not a database artefact |
| Severity | HIGH per scanner. Risk context: OpenSSL is on the TLS termination path of the only Internet-facing component; busybox provides the shell used by the image's entrypoint scripts. Exploitability for these specific CVEs was not assessed; the fixes were available, so the decision was to patch rather than argue severity down |
| Root cause | The upstream image was built before Alpine published the fixed packages |
| Remediation | `edge/Dockerfile` runs `apk upgrade --no-cache` at build time (commit `210a35f`). The nginx and ModSecurity binaries still come from the pinned upstream image. The sample API moved from `distroless/static-debian12` to `static-debian13`, which cleared four UNKNOWN-severity Debian LTS advisories (ca-certificates, tzdata) |
| Retest | Run `20261202T152012Z-verify-local-3a4f91`, commit `210a35f`: both images CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, UNKNOWN 0; all 16 controls pass |
| Residual risk | `apk upgrade` makes builds depend on the Alpine mirror at build time; two builds on different days can differ. Mitigation: record the image digest of every build used for evidence, and rebuild on a schedule so fixes are picked up |

## FND-002: Go standard library CVEs published after the release

| | |
|---|---|
| Status | **Closed** (retest passed) |
| Discovered by | VUL-001 (Trivy image scan), run `20261224T105839Z-verify-local-4b24ad`, commit `0610315`: 15 of 16 local controls pass. The same control passed on 2026-12-13 with the same image definition |
| Asset | `blueforge/sample-api:local`, a static Go binary built with `golang:1.27-alpine@sha256:70bd7dde…` (Go 1.27.4) |
| Items | Five HIGH in the Go standard library: CVE-2026-97044, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053, all fixed in Go 1.27.5 |
| Severity | HIGH per scanner. Not analysed for reachability in this API; treated as a rebuild, which is cheaper than the analysis |
| Root cause | The builder image is pinned by digest, which is what makes a build repeatable and is also why it never picks up a fix by itself. Nothing rebuilt or rescanned the image between the release and this run |
| Remediation | `workloads/sample-api/Dockerfile` pins the current digest of the same tag, `sha256:8a75a689…` (Go 1.27.5), commit `cbb1895` |
| Retest | Run `20261224T110321Z-verify-local-310a66`, commit `cbb1895`: both images CRITICAL 0, HIGH 0; all 16 local controls pass |
| Residual risk | The same will happen again. A passing VUL-001 is true for the day it ran; the README's 16 of 16 names dated runs for that reason. The CI workflow now also runs every Monday, so a new CVE fails a run within a week; it reports the problem and does not rebuild on a newer base by itself, and the schedule starts only once the workflow is on the default branch |

## OBS-001: Docker keeps inactive port bindings on internal-only networks

Not a vulnerability in this deployment; recorded because it changed how a
control is implemented.

The negative-test fixture publishes PostgreSQL as `127.0.0.1:15432`. Because
the database container is attached only to `internal: true` networks, Docker
records the binding in `HostConfig.PortBindings` but leaves
`NetworkSettings.Ports` empty and nothing listens on the host. A check that
reads only the effective bindings passes. The binding becomes live as soon as
a non-internal network is attached, so NET-001 now evaluates configured and
effective bindings separately and fails on either
(`tests/integration/test_local_stack.py`).
