# Owner actions for the AWS stage and publication

**Closed on 2026-12-13 without the AWS stage.** Steps 1–8 were not completed
and are kept for reference; every cloud control is `NOT_TESTED`
([FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md)). Step 9 was done on 2026-12-13 with the
owner's approval: the repository is public and the evidence site is on GitHub
Pages (https://tranlynhathao.github.io/blueforge/).

Everything that only the owner can do, in order. Steps 1–5 create no billable
resource. Step 7 (`terraform apply`) is the first step that costs money, and
it is not run without the owner's explicit approval of the gate in step 6.

The AWS stage is **one session of at most 8 hours, destroyed the same day**
(cost plan, sections 3 and 5): upper bound ≈ $1.35 before tax, ≈ $1.49 with
VAT. Anything not verified inside the session stays `NOT_TESTED`.

Never paste credentials, secret keys, session tokens or root-account details
into a chat, an issue or a file in this repository. Each step runs in your own
terminal.

## Checklist

| # | Action | Who | State on 2026-12-10 |
|---|---|---|---|
| 1 | AWS CLI and Session Manager plugin | owner | done: `aws-cli/2.43.2`, `session-manager-plugin 1.2.896.0` |
| 2 | Non-root profile `blueforge` (step 3): `aws login` as an IAM user, then one `aws configure set` pair | owner | open: the `default` profile uses `aws login`; its session had expired |
| 3 | $15 budget with alerts (step 4) | owner | open |
| 4 | HTTPS client CIDR, alert address and session date in `terraform.tfvars` (step 5) | owner | open |
| 5 | OIDC claims-only run, no AWS call (step 8) | operator | see `evidence/ci-runs.json` |
| 6 | Plan, plan review, approval request (step 6) | operator, then owner | open; needs 2–4 |
| 7 | One session: apply, deploy, verify, drill C, Prowler, evidence export (step 7) | operator | needs the approval in 6 |
| 8 | Repository variable and secrets for the cloud workflow (step 8) | owner | after apply |
| 9 | Teardown the same day, at most 8 h after apply, and leftover check | operator, owner confirms | end of 7 |
| 10 | Public visibility and site hosting (step 9) | owner | separate decision |

## 1–2. AWS CLI and Session Manager plugin (machine only)

Done on 2026-12-03 with `brew upgrade awscli` and
`brew install --cask session-manager-plugin` (the cask's installer needs your
administrator password, so it runs in your own terminal). Check:

```sh
aws --version
session-manager-plugin --version
```

## 3. A non-root identity for BlueForge (no cost)

Never the root user, never long-lived access keys. State found on
2026-12-10: the only CLI profile is `default`, which uses `aws login`
(temporary console credentials); its session had expired, so whether it is
root or an IAM user is not known yet.

1. Sign in again **as a non-root IAM user** (not the root e-mail address):
   ```sh
   aws login --profile default
   ```
2. The operator then checks, read-only: the identity type (must be an IAM user or an assumed role, never root), whether the account belongs to an AWS Organization, and whether IAM Identity Center has an organization instance.
3. Then one of:

| Finding | What to do |
|---|---|
| Non-root IAM user with administrator rights (expected) | Reuse it through a `blueforge` profile that asks the CLI for fresh credentials each time (works with Terraform, boto3 and the AWS CLI); see below |
| IAM Identity Center **organization** instance already exists | Permission set `BlueForgeDeployer` (`AdministratorAccess`, 1-hour session) assigned to your user on this account; `aws configure sso --profile blueforge` (session name `blueforge`, scope `sso:account:access`, region `ap-southeast-1`, output `json`) |
| Root only, or Identity Center only as an **account** instance | Stop. An account instance has no permission sets and no AWS account access. Either enable Identity Center with AWS Organizations (free, no new account, but it makes this account a management account: a separate decision), or create one IAM user with console access, MFA and `AdministratorAccess`, without access keys, and use row 1 |

Reusing `aws login` (row 1), without editing `~/.aws/config` by hand; `aws configure set` adds a profile and keeps the others:

```sh
aws configure set credential_process "aws configure export-credentials --profile default --format process" --profile blueforge
aws configure set region ap-southeast-1 --profile blueforge
aws sts get-caller-identity --profile blueforge     # must show an IAM user or assumed role, not :root
```

Terraform's AWS SDK does not read `aws login` sessions directly; the
`credential_process` line hands it the same temporary credentials. AWS
documents that the CLI and SDKs refresh them every 15 minutes as needed, for
up to the IAM principal's session duration (at most 12 hours), after which
`aws login` must run again. Terraform, boto3 and the CLI therefore keep
working through the session. Sign in right before `terraform apply` so the
login covers the whole 8-hour window and the teardown; if it ends anyway,
`aws login` again and continue the teardown. An IAM user without
administrator rights also needs the `SignInLocalDevelopmentAccess` managed
policy to use `aws login`.

One exception: the runner passes Prowler, which runs in a container, a
snapshot of the credentials, and a snapshot is not refreshed. It is valid for
at most 15 minutes, so a longer scan fails with expired credentials. Then
VUL-101 is rerun once with a fresh snapshot, or stays `NOT_TESTED`.

## 4. Budget alert (no cost: budgets with alerts are free)

Billing → Budgets → Create budget → Customize (advanced) → Cost budget:
name `BlueForge-Lab`, $15, monthly, alerts on **actual** cost at $2, $5, $10
and $15 to your e-mail. It alerts and does not stop spending; AWS refreshes
budget data about every 8–12 hours, so during one session it may not update
at all (cost plan, section 5). The same with the CLI:

```sh
ACCOUNT=$(aws sts get-caller-identity --profile blueforge --query Account --output text)
EMAIL='you@example.com'   # your alert address; stays in your shell only
cat > "$TMPDIR/budget.json" <<JSON
{"BudgetName":"BlueForge-Lab","BudgetLimit":{"Amount":"15","Unit":"USD"},"TimeUnit":"MONTHLY","BudgetType":"COST"}
JSON
python3 - "$EMAIL" > "$TMPDIR/notify.json" <<'PY'
import json, sys
print(json.dumps([{"Notification": {"NotificationType": "ACTUAL", "ComparisonOperator": "GREATER_THAN",
                                    "Threshold": t, "ThresholdType": "ABSOLUTE_VALUE"},
                   "Subscribers": [{"SubscriptionType": "EMAIL", "Address": sys.argv[1]}]} for t in (2, 5, 10, 15)]))
PY
aws budgets create-budget --profile blueforge --account-id "$ACCOUNT" \
  --budget "file://$TMPDIR/budget.json" --notifications-with-subscribers "file://$TMPDIR/notify.json"
rm "$TMPDIR/budget.json" "$TMPDIR/notify.json"
```

## 5. Decide the HTTPS client range and the alert address

- **CIDR.** Port 443 will accept connections only from these ranges. For one machine, use your current public IPv4 address as a `/32`:
  ```sh
  curl -4 -s https://checkip.amazonaws.com    # e.g. 203.0.113.10 → "203.0.113.10/32"
  ```
  If your address changes during the window, the CIDR must be updated with a new `terraform apply`. That is an update the plan review shows, not something done silently.
- **Alert e-mail.** Receives DET-* alerts from SNS. After apply, AWS sends a confirmation e-mail, and you must click the link before e-mail alerts are delivered. Drill C counts an e-mail notification only after you confirm that it arrived.

Both values go only into git-ignored files on your machine:

```sh
cp infra/terraform/terraform.tfvars.example infra/terraform/terraform.tfvars   # edit: account_id, allowed_https_cidrs, alert_email, expires_on
cp environments/aws.yaml.example environments/aws.yaml                         # account_id, region, profile, CIDR now; instance, bucket and IP after apply
```

## 6. Plan and approval gate

With your SSO session active (`aws sso login --profile blueforge`), the plan
is made and reviewed without changing anything:

```sh
cd infra/terraform && AWS_PROFILE=blueforge terraform init && AWS_PROFILE=blueforge terraform plan -out=blueforge.tfplan
terraform show -json blueforge.tfplan > blueforge.tfplan.json && shasum -a 256 blueforge.tfplan
cd ../.. && uv run blueforge plan-review --plan infra/terraform/blueforge.tfplan.json -e aws   # must pass
```

`plan-review` refuses a source with uncommitted changes in `infra/terraform`
or `detections`, and prints the commit the plan was made from.

The plan is made from a clean checkout of the release commit: the review also
checks the Terraform source (no `dynamic` blocks, every policy a plain policy
document reference), which is only meaningful for the source the plan came
from. Policy documents that reference resources created in the same apply
(bucket, topic, key ARNs) are rendered only at apply time; for those the plan
review can check only what the configuration shows, so every policy is checked
again, as applied, right after apply (step 7).

The plan file contains the alert address and the account ID; it stays on
your machine and is never committed. The operator then gives you one approval
request with: the release commit, the SHA-256 of `blueforge.tfplan`, the AWS
identity and region the plan was made with, the resource inventory, the cost
estimate, the approved CIDR, the notification set-up, the teardown procedure
and the latest independent re-review result.

Reply with an explicit approval that names:
- the commit and the plan hash,
- region `ap-southeast-1`,
- the $15 budget,
- the session date (one day between Dec 6 and Dec 13) and that the resources exist for at most 8 hours, destroyed the same day,
- that no second session or extension is approved by this reply.

Budget approval alone is not approval to apply. A new plan (another commit,
CIDR or address) needs a new approval.

## 7. The session (run by the operator with your profile, after approval)

Session date: **2026-12-11**, fallback 2026-12-12. Before the plan, on the
same day, with the `blueforge` profile working (all read-only):

```sh
scripts/aws-inventory.sh before                 # pre-deployment inventory, git-ignored (owner-notes/aws/)
uv run blueforge aws-leftovers -e aws           # BlueForge names and tags only; must exit 0
aws iam list-open-id-connect-providers --profile blueforge   # does token.actions.githubusercontent.com exist?
```

The account does not have to be empty: only resources with BlueForge names
or the `Project=blueforge` tag are managed, and everything else must be
unchanged after teardown. If the account already has the GitHub OIDC
provider (an account can hold only one per URL), set
`create_github_oidc_provider = false` in `terraform.tfvars`: the lab then
uses it without changing or deleting it. If that provider's client IDs do not
include `sts.amazonaws.com`, it is left as it is and the OIDC role assumption
stays `NOT_TESTED` unless you separately authorize adding the audience.

The teardown commands (cost plan, section 7) are ready before anything is
created, and the stop rules of cost plan section 5 apply: a step blocked for
45 minutes is abandoned and marked `NOT_TESTED`; teardown starts at the latest
6 h 30 min after apply.

```sh
cd infra/terraform && AWS_PROFILE=blueforge terraform apply blueforge.tfplan   # the approved plan file only; the paid step
AWS_PROFILE=blueforge terraform show -json > blueforge.state.json   # contains account details: never committed, deleted after
cd ../.. && uv run blueforge plan-review --state infra/terraform/blueforge.state.json -e aws   # must pass
```

If the state check fails, nothing is deployed and the lab is destroyed at
once (`terraform destroy`), not repaired in place.

Then:
1. `scripts/gen-aws-secrets.sh <public_ip>` and `scripts/build-release-images.sh`.
2. `uv run blueforge drill -s baseline -e aws`: the Ansible baseline twice; the second run must change nothing.
3. Ansible `deploy.yml -e bf_release=<commit>`.
4. `uv run blueforge verify -e aws` (includes the external port scan, TLS with the lab CA, WAF at the edge, IAM simulation, SSM, CloudTrail, log delivery, Prowler).
5. Set the variable and secrets of step 8 and dispatch `cloud-verify.yml` (OIDC role assumption from GitHub).
6. `uv run blueforge drill -s cloud-change -e aws`; you confirm that the SNS e-mail arrived (confirm the subscription link first).
7. Screenshots of the console views listed in cost plan section 7 and of the running site; `blueforge publish` for the runs.
8. `terraform destroy`; `terraform state list` (empty); `blueforge aws-leftovers -e aws` (exit 0: a BlueForge KMS key in `PendingDeletion` is the expected result, not a leftover, and deletes itself after 7 days); `scripts/aws-inventory.sh after` (the only difference from `before` is that key). Delete the repository secrets.
9. Keep `terraform.tfstate` and its backup until step 8 has passed **and** the next day's billing check shows nothing accruing: if destroy failed partway, the state is what lets Terraform finish it. Only then delete the state, `blueforge.state.json` and the plan files.
10. The next day: Billing → Bills and Cost Explorer show the actual cost; it is recorded in `docs/FINAL_ACCEPTANCE.md`.

## 8. GitHub repository and the cloud workflow

Done on 2026-12-03 with your approval: private repository
`tranlynhathao/blueforge`, history audited (gitleaks, `git-ai-trace range`,
`blueforge check-evidence`) before the first push, CI run on GitHub and
recorded in `evidence/ci-runs.json`. Making it public is a separate decision.

**No GitHub environment.** GitHub Free offers environments only for public
repositories; Pro offers them for private repositories but without required
reviewers (GitHub Docs, "Managing environments for deployment", read
2026-12-03). The repository has no environment, and the design does not need
one or any change to the repository's OIDC settings. The verifier role trusts
a token only when all of these match exactly (`infra/terraform/iam.tf`), with
the values committed in `infra/terraform/github-oidc.json`:

| Claim | Value |
|---|---|
| `aud` | `sts.amazonaws.com` |
| `sub` (default immutable subject) | `repo:tranlynhathao@118340413/blueforge@1481683326:ref:refs/heads/main` |
| `repository_id`, `repository_owner_id` | 1481683326, 118340413 |
| `ref` | `refs/heads/main` |
| `job_workflow_ref` | `tranlynhathao/blueforge/.github/workflows/cloud-verify.yml@refs/heads/main` |
| `actor_id` | 118340413 (you; a run dispatched by anyone else does not match) |

AWS lists all six claims besides `aud` as supported condition keys for
GitHub (IAM User Guide, "Available keys for AWS OIDC federation", read
2026-12-03). What this replaces and what it does not: a required reviewer
would ask for approval on every run; here only your own dispatch from `main`
of this one file can assume the role. Nothing stops you from dispatching it
by mistake, which is acceptable for a read-only role with 15-minute sessions.

1. **Claims-only run, before any role exists** (no AWS call):
   ```sh
   gh workflow run cloud-verify.yml --ref main -f claims_only=true
   ```
   It records the selected claims and the expected values (never the token) in the `oidc-claims` artifact and fails unless every value equals `github-oidc.json`. Record such a run in `evidence/ci-runs.json` with workflow `oidc-claims`: it made no AWS call and is not cloud verification.
2. **After apply**, for the cloud workflow, as repository-level settings:
   ```sh
   gh variable set BF_VERIFIER_ROLE_ARN --body "$(terraform -chdir=infra/terraform output -raw verifier_role_arn)"
   gh secret set BF_AWS_ACCOUNT_ID          # paste at the prompt, not in a chat
   gh secret set BF_ALLOWED_HTTPS_CIDRS     # JSON list, e.g. ["203.0.113.10/32"]
   ```
   Repository secrets are not passed to workflows from forks, and `ci.yml` does not reference them. Delete them after teardown (`gh secret delete ...`, `gh variable delete ...`).
3. **Actions cost in a private repository** (GitHub Docs, "GitHub Actions billing", read 2026-12-03): GitHub Free includes $12 of compute a month (about 2,000 minutes on the standard Linux 2-core runner at $0.006 per minute) and 500 MB of artifact storage. With no payment method on file, usage is blocked when the included amount is used up; nothing is charged.
4. CI counts as passing only after a workflow has actually run on GitHub; each run is recorded in `evidence/ci-runs.json` with its URL, commit and conclusion.

## 9. Hosting the evidence site (no paid hosting without approval)

`uv run blueforge site` writes a static site to `site/dist/`. It works offline and can be opened from disk.

Free options, as of 2026-12-03 (check the current terms before choosing):
- **GitHub Pages.** On GitHub Free it works only in public repositories; private repositories need GitHub Pro or Team. A Pages site is publicly visible on the Internet **even when its repository is private** (GitHub Docs, "What is GitHub Pages?"), so enabling Pages is a publication decision.
- **Cloudflare Pages.** Has a free plan that serves static files, and needs a Cloudflare account.
- **Neither.** Share the built site as an archive, or show it locally during the interview.

No domain is bought, and nothing is published, without your approval. Publishing the site publishes every run in `evidence/`.

Prepared, not enabled: `.github/workflows/pages.yml` builds the site from committed evidence and deploys it to Pages. It runs only when dispatched from `main`, and only after Pages is enabled with the "GitHub Actions" source. Before any public release:
1. Re-audit what would become public: every ref and the history reachable from `main` (`gitleaks git`, `git-ai-trace range`, `blueforge check-evidence`), and the built site (`gitleaks dir -c .gitleaks.toml site/dist`). The local branch `pre-rewrite-main` and the backup bundle are never pushed. 39 of the 70 commits on `origin/main` (at `5cea8fb`) hold files that name the AI tools used: the reviewing tool, the session commands were run in, and the file name of a removed raw review record in the commit map. The current tree names none. This is kept as truthful history, not rewritten.
2. Decide visibility: on GitHub Free, Pages needs a public repository (`gh repo edit --visibility public --accept-visibility-change-consequences`).
3. Settings → Pages → Source: GitHub Actions; then `gh workflow run pages.yml --ref main`.
