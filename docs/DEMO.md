# Demo script (about 10 minutes, local)

Everything below runs on one machine with Docker. Show real output only: if a
step fails during the demo, show the failure and the run record it produced.

| # | Show | Command | What to point at |
|---|---|---|---|
| 1 | The stack and its exposure | `make up` then `docker compose ps` | Only the edge publishes a port, and only on 127.0.0.1 |
| 2 | Controls run against the live system | `make verify` | 16 local controls; open `runs/<id>/report.html` |
| 3 | A control failing for the right reason | `uv run pytest -q -m integration` | The seeded insecure stack fails NET-001, NET-002, CTR-001 and DRF-001 |
| 4 | Drill A: attack → block → audit → detection | `uv run blueforge drill -s waf` | Request IDs: blocked at the edge, never seen by the API; rule IDs; latency |
| 5 | Drill B: enumeration → alert → response | `uv run blueforge drill -s authz` | DET-APP-001 fires for the enumerating actor, not the normal one; the token is revoked |
| 6 | Inconsistent edits to evidence are detected | Change one byte of an evidence file, or flip a verdict, in a copy, then run `uv run blueforge check-evidence` there | Hash or verdict mismatch; the site build refuses it too. Limit: someone with write access can regenerate a consistent set; provenance rests on the git history, and signing would be the next step |
| 7 | The evidence site | `make site`, open `site/dist/index.html` | Results per environment; AWS shown as not tested; every status links to its run |
| 8 | Linux baseline (optional, ~5 min) | `make linux-lab baseline-lab` | Unhardened container fails; first apply changes tasks, second changes 0 |
| 9 | The AWS design and its gate | [CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md), `infra/terraform/iam.tf`, `blueforge/aws_drills.py` | Not deployed; cost, approval and teardown first; drill C only touches the canary group |

After an approved AWS deployment, add:
- `blueforge verify -e aws`
- drill C, with its CloudTrail, EventBridge and SNS timings
- the Prowler result
- the teardown check
