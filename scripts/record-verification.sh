#!/usr/bin/env bash
# Record the output of the repository-level checks that are not evidence runs
# (unit and integration tests, Go tests, Terraform, workflow and Ansible lint,
# Trivy on Terraform, the site build and its axe accessibility check), so
# docs/FINAL_ACCEPTANCE.md can cite real output.
#
# usage: scripts/record-verification.sh            (needs a clean working tree)
# writes docs/verification/<commit>/<check>.txt and SUMMARY.txt
#
# Each file holds the command, its exit code and its output with the repository
# path and the home directory replaced. Nothing is interpreted or edited.
set -uo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "refusing: commit your changes first (results must belong to one commit)" >&2
  exit 3
fi
commit=$(git rev-parse --short=12 HEAD)
out="docs/verification/$commit"
mkdir -p "$out"
: > "$out/SUMMARY.txt"

record() {
  local name=$1
  shift
  local file="$out/$name.txt"
  {
    echo "\$ $*"
    echo "# commit $commit, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    "$@" 2>&1
    echo "# exit code $?"
  } | sed -e "s#$root#<repo>#g" -e "s#$HOME#~#g" > "$file"
  printf '%-22s %s\n' "$name" "$(tail -1 "$file")" >> "$out/SUMMARY.txt"
}

record pytest-unit uv run pytest -q -p no:cacheprovider
record pytest-integration uv run pytest -q -p no:cacheprovider -m integration
record go-test bash -c 'cd workloads/sample-api && go test -count=1 ./...'
record terraform-validate bash -c 'cd infra/terraform && terraform fmt -check && terraform validate -no-color'
record trivy-terraform trivy config --quiet --format table infra/terraform
record actionlint docker run --rm -v "$root":/repo -w /repo rhysd/actionlint:1.7.12 -no-color
record zizmor zizmor --persona auditor .github/workflows/
record ansible-lint bash -c 'cd configuration/ansible && uvx -p 3.13 ansible-lint baseline.yml audit.yml deploy.yml'
record check-evidence uv run blueforge check-evidence
record controls-validate uv run blueforge validate
record site-build uv run blueforge site
# axe-core and playwright-core are not project dependencies; point
# AXE_NODE_PATH at a node_modules directory that has both.
if [ -n "${AXE_NODE_PATH:-}" ]; then
  record axe-site env NODE_PATH="$AXE_NODE_PATH" node scripts/axe-check.mjs site/dist
fi

cat "$out/SUMMARY.txt"
