SHELL := /bin/bash
.DEFAULT_GOAL := help

# Auto-detect Docker Compose vs Podman Compose (Ubuntu & Fedora)
ifndef COMPOSE
COMPOSE := $(shell if docker compose version >/dev/null 2>&1; then echo "docker compose"; elif podman compose version >/dev/null 2>&1; then echo "podman compose"; elif command -v podman-compose >/dev/null 2>&1; then echo "podman-compose"; else echo "docker compose"; fi)
endif

# Auto-detect SELinux (Fedora) for bind mounts
SELINUX_ENFORCING := $(shell if command -v getenforce >/dev/null 2>&1 && getenforce 2>/dev/null | grep -qiE "Enforcing|Permissive"; then echo 1; else echo 0; fi)
ifeq ($(SELINUX_ENFORCING),1)
export VOL_Z := :z
export VOL_RO_Z := ,z
else
export VOL_Z :=
export VOL_RO_Z :=
endif

ES_URL       ?= http://127.0.0.1:9200
KIBANA_URL   ?= http://127.0.0.1:5601
OLLAMA_URL   ?= http://localhost:11434
OLLAMA_MODEL ?= qwen3.5:4b

.PHONY: help env-info init certs deps up wait kibana-setup warmup status logs down clean

help: ## Show available setup targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

env-info: ## Display detected runtime, SELinux status, and Pipenv
	@echo "Container runtime : $(COMPOSE)"
	@echo "SELinux active    : $(SELINUX_ENFORCING) (VOL_Z='$(VOL_Z)', VOL_RO_Z='$(VOL_RO_Z)')"
	@echo "Pipenv            : $$(command -v pipenv || echo 'NOT FOUND')"

init: ## Create folders, writable nginx log, and default .env
	mkdir -p scripts nginx logstash/pipeline certs nginx-logs
	touch nginx-logs/access.log
	chmod 777 nginx-logs && chmod 666 nginx-logs/access.log
	@if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env && echo "[+] Created .env"; fi

certs: init ## Generate local Root CA and NGINX TLS certificate
	@bash scripts/generate_certs.sh

deps: ## Install Python dependencies in Pipenv
	pipenv install

up: init ## Start ELK 9.6 + HTTPS NGINX stack and wait until healthy
	@if [ ! -f certs/server.crt ]; then $(MAKE) --no-print-directory certs; fi
	$(COMPOSE) up -d
	@$(MAKE) --no-print-directory wait

wait: ## Wait for Elasticsearch and Kibana to come online
	@echo "[*] Waiting for Elasticsearch ($(ES_URL))..."
	@until curl -sf --max-time 5 "$(ES_URL)" >/dev/null; do sleep 3; done
	@echo "[+] Elasticsearch ready."
	@echo "[*] Waiting for Kibana ($(KIBANA_URL)) to become available..."
	@until curl -sf --max-time 5 "$(KIBANA_URL)/api/status" | grep -q '"level":"available"'; do sleep 3; done
	@echo "[+] Kibana ready."

kibana-setup: ## Create Kibana Data Views (web-security-logs & ai-triage-audit)
	@echo "[*] Waiting for Kibana Data Views API..."
	@for i in $$(seq 1 20); do \
		code=$$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 --max-time 5 \
			"$(KIBANA_URL)/api/data_views" -H "kbn-xsrf: true"); \
		[ "$$code" = "200" ] && break; \
		sleep 2; \
	done
	@echo "[*] Creating Kibana Data Views..."
	@for spec in \
		'web-security-logs*|Web Security Logs' \
		'ai-triage-audit*|AI Triage Governance Audit'; do \
		title="$${spec%%|*}"; name="$${spec##*|}"; \
		code=$$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 15 \
			-X POST "$(KIBANA_URL)/api/data_views/data_view" \
			-H "kbn-xsrf: true" -H "Content-Type: application/json" \
			-d "{\"data_view\":{\"title\":\"$$title\",\"name\":\"$$name\",\"timeFieldName\":\"@timestamp\"}}"); \
		echo "    - $$name (HTTP $$code)"; \
	done
	@echo "[+] Data Views ready -> $(KIBANA_URL)/app/discover"

warmup: ## Pull and pre-load local Ollama model into GPU VRAM before demo
	@ollama pull "$(OLLAMA_MODEL)"
	@curl -s "$(OLLAMA_URL)/api/generate" -d '{"model":"$(OLLAMA_MODEL)","prompt":"ready","stream":false,"keep_alive":"30m"}' >/dev/null
	@ollama ps

status: ## Check running containers and Elasticsearch indices
	$(COMPOSE) ps
	@echo ""
	@curl -s "$(ES_URL)/_cat/indices/web-security-logs*,ai-triage-audit*?v&h=health,status,index,docs.count,store.size"

logs: ## Tail Logstash and NGINX logs
	$(COMPOSE) logs -f --tail=30 logstash nginx-target

down: ## Stop and remove containers
	$(COMPOSE) down

clean: down ## Stop containers and clear logs & generated certs
	rm -rf nginx-logs/* certs/*