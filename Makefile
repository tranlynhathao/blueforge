# BlueForge developer entry points. Everything runs locally; nothing here
# touches AWS (see infra/terraform and docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md).
.PHONY: help secrets up down ps verify drills test test-integration lint report clean-runs linux-lab linux-lab-down baseline-lab site

help:
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

secrets: ## Generate local-only secrets and TLS certificate in .secrets/
	./scripts/gen-local-secrets.sh

# The edge reads its certificate at start and on reload only, so a certificate
# that `secrets` just renewed needs the reload when the stack was already up.
# The reload returns before the workers are replaced: wait until the edge
# serves the certificate that is on disk, and fail if it never does.
up: secrets ## Build and start the local stack (edge on 127.0.0.1:8443)
	docker compose up -d --build --wait
	docker compose exec -T edge nginx -s reload
	@want=$$(openssl x509 -noout -fingerprint -sha256 -in .secrets/tls.crt); \
	for _ in 1 2 3 4 5 6 7 8 9 10; do \
	  got=$$(openssl s_client -connect 127.0.0.1:8443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null); \
	  [ "$$got" = "$$want" ] && exit 0; sleep 1; \
	done; echo "the edge does not serve the certificate in .secrets/tls.crt" >&2; exit 1

down: ## Stop the stack and delete its volume
	docker compose down -v --remove-orphans

ps:
	docker compose ps

verify: ## Run every control against the local stack and write a report
	uv run blueforge verify --environment local

drills: ## Run the local detection drills (WAF and authorization)
	uv run blueforge drill --scenario waf
	uv run blueforge drill --scenario authz

test: ## Unit tests for the runner and the sample API
	uv run pytest
	cd workloads/sample-api && go test ./...

test-integration: ## Integration and negative tests (needs Docker)
	uv run pytest -m integration

lint:
	uv run ruff check blueforge tests
	uv run ruff format --check blueforge tests
	cd workloads/sample-api && gofmt -l . && go vet ./...
	cd configuration/ansible && uvx -p 3.13 ansible-lint baseline.yml audit.yml
	cd infra/terraform && terraform fmt -check -recursive

linux-lab: ## Start the isolated Amazon Linux 2023 x86-64 container for the Ansible baseline
	./scripts/linux-lab.sh up

linux-lab-down:
	./scripts/linux-lab.sh down

baseline-lab: ## Apply the baseline twice (idempotency drill), then verify LNX controls
	uv run blueforge drill --scenario baseline --environment linux-lab --strict
	uv run blueforge verify --environment linux-lab --strict

site: ## Build the static evidence website into site/dist (fails on invalid evidence)
	uv run blueforge site

clean-runs: ## Delete local evidence runs
	rm -rf runs/
