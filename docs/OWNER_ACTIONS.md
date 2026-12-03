# Owner actions for the AWS stage and publication

Everything that only the owner can do, in order. Nothing here has been done
yet. Steps 1–2 change only the owner's own machine, and steps 3–6 create no
billable resource. Step 7 (`terraform apply`) is the first step that costs
money, and it is not run without the owner's explicit approval of
[CLOUD_COST_AND_DEPLOYMENT_PLAN.md](CLOUD_COST_AND_DEPLOYMENT_PLAN.md).

Never paste credentials, secret keys, session tokens or root-account details
into a chat, an issue or a file in this repository. Each step runs in your own
terminal, prefixed with `!` if you run it inside the Claude Code session.

## 1. Repair the AWS CLI (machine only)

The installed AWS CLI fails at start with a shared-library version mismatch
(found 2026-12-02). Smallest fix: upgrade the Homebrew formula so it is
rebuilt against the current libraries. This does not touch `~/.aws`.

```sh
brew upgrade awscli
aws --version            # must print aws-cli/2.x without an error
```

## 2. Install the Session Manager plugin (machine only)

Ansible's `aws_ssm` connection and `aws ssm start-session` need it.

```sh
brew install --cask session-manager-plugin
session-manager-plugin --version
```

## 3. A non-root identity for BlueForge (no cost)

Use IAM Identity Center with temporary credentials, never the root user and
never long-lived access keys.

1. In the IAM Identity Center console, with your own administrator user (not root):
   1. Create a permission set `BlueForgeDeployer` with a 1-hour session.
      - Terraform creates IAM roles, an OIDC provider, KMS keys, VPC, EC2, S3, CloudTrail, CloudWatch, EventBridge, SNS and SQS resources. The AWS managed policy `AdministratorAccess` is the practical choice for this permission set during the window.
      - Remove the assignment after teardown. A tighter, service-scoped policy is a documented next step.
   2. Assign the permission set to your user on the lab account only.
2. On this machine, add a profile named `blueforge`. `aws configure sso` adds a section to `~/.aws/config` and does not replace existing profiles:
   ```sh
   aws configure sso --profile blueforge     # region ap-southeast-1, output json
   aws sso login --profile blueforge
   aws sts get-caller-identity --profile blueforge
   ```
   The ARN must look like `arn:aws:sts::<account>:assumed-role/AWSReservedSSO_BlueForgeDeployer_.../<you>`. It must not end in `:root`, and it must not be an IAM user.

**If IAM Identity Center cannot be enabled**, the fallback is `aws login`
(AWS CLI 2.32.0 or later) with a non-root IAM identity that signs in to the
console with MFA. It works, with limits that matter here (AWS SDKs and Tools
Reference Guide, "Login credentials provider", read 2026-12-03):

| Tool | IAM Identity Center profile | `aws login` profile |
|---|---|---|
| AWS CLI | yes | yes |
| boto3 (the BlueForge runner) | yes | yes, only with the CRT extra (`botocore[crt]`), not installed in this project |
| Terraform AWS provider (AWS SDK for Go V2) | yes | **no**: the Go V2 SDK is listed as not supporting it. Credentials would have to be exported into the environment for each run (`aws configure export-credentials --profile blueforge --format env`), and those expire after 15 minutes |
| Prowler (container) | yes: receives the session's role credentials, valid for the permission set's session length | receives credentials that expire after 15 minutes, which can be shorter than a scan |

So IAM Identity Center is the supported path. Use `aws login` only if
Identity Center is unavailable, and expect to export short-lived credentials
for Terraform. `aws login` with the root user is never used for BlueForge.

## 4. Budget alert (no cost: budgets with alerts are free)

Create a monthly cost budget of $15 for the lab account **before** any apply.
It alerts and does not stop spending (cost plan, section 5).

```sh
ACCOUNT=$(aws sts get-caller-identity --profile blueforge --query Account --output text)
EMAIL='you@example.com'   # your alert address; stays in your shell only
cat > "$TMPDIR/budget.json" <<JSON
{"BudgetName":"blueforge-lab","BudgetLimit":{"Amount":"15","Unit":"USD"},"TimeUnit":"MONTHLY","BudgetType":"COST"}
JSON
cat > "$TMPDIR/notify.json" <<JSON
[
 {"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":33.3,"ThresholdType":"PERCENTAGE"},"Subscribers":[{"SubscriptionType":"EMAIL","Address":"$EMAIL"}]},
 {"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":66.7,"ThresholdType":"PERCENTAGE"},"Subscribers":[{"SubscriptionType":"EMAIL","Address":"$EMAIL"}]},
 {"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":100,"ThresholdType":"PERCENTAGE"},"Subscribers":[{"SubscriptionType":"EMAIL","Address":"$EMAIL"}]},
 {"Notification":{"NotificationType":"FORECASTED","ComparisonOperator":"GREATER_THAN","Threshold":100,"ThresholdType":"PERCENTAGE"},"Subscribers":[{"SubscriptionType":"EMAIL","Address":"$EMAIL"}]}
]
JSON
aws budgets create-budget --profile blueforge --account-id "$ACCOUNT" \
  --budget "file://$TMPDIR/budget.json" --notifications-with-subscribers "file://$TMPDIR/notify.json"
rm "$TMPDIR/budget.json" "$TMPDIR/notify.json"
```

The console (Billing → Budgets → Create budget → Cost budget) does the same.

## 5. Decide the HTTPS client range and the alert address

- **CIDR.** Port 443 will accept connections only from these ranges. For one machine, use your current public IPv4 address as a `/32`:
  ```sh
  curl -s https://checkip.amazonaws.com    # e.g. 203.0.113.10 → "203.0.113.10/32"
  ```
  If your address changes during the window, the CIDR must be updated with a new `terraform apply`. That is an update the plan review shows, not something done silently.
- **Alert e-mail.** Receives DET-* alerts from SNS. After apply, AWS sends a confirmation e-mail, and you must click the link before e-mail alerts are delivered. Drill C counts an e-mail notification only after you confirm that it arrived.

Both values go only into git-ignored files on your machine:

```sh
cp infra/terraform/terraform.tfvars.example infra/terraform/terraform.tfvars   # edit: account_id, allowed_https_cidrs, alert_email, github_repository, github_owner_id, github_repository_id
cp environments/aws.yaml.example environments/aws.yaml                         # filled after apply from terraform output
```

## 6. Approve

Reply with an explicit approval that names:
- the plan revision (commit),
- region `ap-southeast-1`,
- the $15 budget,
- the window: apply on or after Dec 6, destroy by Dec 13 (no extension without a separate approval),
- that resources may exist until that date.

Budget approval alone is not approval to apply.

## 7. After approval (run by the operator with your profile)

```sh
aws sso login --profile blueforge
cd infra/terraform && terraform init && terraform plan -out=blueforge.tfplan
terraform show -json blueforge.tfplan > blueforge.tfplan.json
cd ../.. && uv run blueforge plan-review --plan infra/terraform/blueforge.tfplan.json -e aws   # must pass
cd infra/terraform && terraform apply blueforge.tfplan                                       # the paid step
```

Then:
1. `scripts/gen-aws-secrets.sh <public_ip>`.
2. `scripts/build-release-images.sh`.
3. Ansible: `baseline.yml`, then `deploy.yml -e bf_release=<commit>`.
4. `blueforge verify -e aws`.
5. Drills.
6. Prowler.
7. Teardown and `blueforge aws-leftovers` (cost plan, section 7).

## 8. GitHub repository (only when you decide to publish)

Before anything is pushed, the operator runs and shows you:
- `gitleaks git` over the full history, plus `gitleaks dir`,
- `~/.agent-os/global/git-policy/git-ai-trace range`,
- `blueforge check-evidence`, plus a review of `evidence/` for account IDs or addresses. Local runs contain none, and AWS runs are redacted by the runner.

You then decide:

1. **Visibility.** Create the repository as **private**. Making it public is a separate decision, taken after reviewing the published evidence.
2. **Push approval.** Give it explicitly, naming the repository.
3. **For the cloud CI workflow**, in the repository settings:
   ```sh
   # OIDC subject must include the workflow file and ref (the verifier role trusts only that subject)
   gh api -X PUT repos/<owner>/<repo>/actions/oidc/customization/sub \
     -F use_default=false -f 'include_claim_keys[]=repo' -f 'include_claim_keys[]=context' -f 'include_claim_keys[]=job_workflow_ref'
   ```
   - Create the environment `aws-lab`: deployment branches `main` only, with yourself as required reviewer.
   - Repositories created after 2026-07-15 get an **immutable** OIDC subject: `repo:OWNER@OWNER-ID/REPO@REPO-ID:...` (GitHub Docs, "OpenID Connect reference"). A name-only trust policy never matches. Put the two IDs in `terraform.tfvars`:
     ```sh
     gh api repos/<owner>/<repo> --jq '.owner.id, .id'
     ```
   - **Before `terraform apply`**, run the workflow once with `claims_only=true`; it makes no AWS call:
     ```sh
     gh workflow run cloud-verify.yml --ref main -f claims_only=true
     ```
     It records the token's `sub`, `job_workflow_ref`, `ref`, `environment` and `aud` (never the token) in the run artifact. It fails unless `sub` equals the subject that `infra/terraform/iam.tf` builds. The docs define `job_workflow_ref` only for reusable workflows, and `cloud-verify.yml` is not one, so this run is how the claim is confirmed.
     The run computes the expected subject from the token's own IDs, so it does not prove that `terraform.tfvars` holds the same IDs. Compare them before apply:
     ```sh
     gh run download <run-id> -n oidc-claims -D "$TMPDIR/claims"
     jq -r '.repository_owner_id, .repository_id' "$TMPDIR/claims/oidc-claims.json"
     grep -E 'github_(owner|repository)_id' infra/terraform/terraform.tfvars
     ```
     Record such a run in `evidence/ci-runs.json` with workflow `oidc-claims`, not `cloud-verify`: it made no AWS call and is not cloud verification.
   - Environment variable `BF_VERIFIER_ROLE_ARN` (from `terraform output verifier_role_arn`).
   - Environment secrets `BF_AWS_ACCOUNT_ID` and `BF_ALLOWED_HTTPS_CIDRS` (JSON list).
4. **Actions cost in a private repository** (GitHub Docs, "GitHub Actions billing", read 2026-12-03): GitHub Free includes $12 of compute a month (about 2,000 minutes on the standard Linux 2-core runner at $0.006 per minute) and 500 MB of artifact storage. With no payment method on file, usage is blocked when the included amount is used up; nothing is charged. Standard runners are free in public repositories. The actual minutes per CI run are recorded after the first run.
5. CI counts as passing only after a workflow has actually run on GitHub. The run is then recorded in `evidence/ci-runs.json` with its URL, commit and conclusion; the evidence site rejects entries without a GitHub URL.

## 9. Hosting the evidence site (no paid hosting without approval)

`uv run blueforge site` writes a static site to `site/dist/`. It works offline and can be opened from disk.

Free options, as of 2026-12-03 (check the current terms before choosing):
- **GitHub Pages.** On GitHub Free it works only in public repositories; private repositories need GitHub Pro or Team. A Pages site is publicly visible on the Internet **even when its repository is private** (GitHub Docs, "What is GitHub Pages?"), so enabling Pages is a publication decision.
- **Cloudflare Pages.** Has a free plan that serves static files, and needs a Cloudflare account.
- **Neither.** Share the built site as an archive, or show it locally during the interview.

No domain is bought, and nothing is published, without your approval. Publishing the site publishes every run in `evidence/`.
