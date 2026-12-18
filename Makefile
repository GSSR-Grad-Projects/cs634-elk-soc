SHELL := /bin/bash
.DEFAULT_GOAL := help

ES_URL      ?= http://localhost:9200
KIBANA_URL  ?= http://localhost:5601
TARGET_URL  ?= http://localhost:8080
OLLAMA_MODEL ?= llama3.2
TMUX_SESSION ?= elk-ai-soc

.PHONY: help init deps up wait kibana-setup status logs down clean \
        traffic-normal attack-sqli attack-sqlmap attack-all \
        watch-alerts triage demo-tmux demo-parallel

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} \
		/^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

init: ## Create required directories and empty nginx log file
	mkdir -p logstash/pipeline nginx-logs
	touch nginx-logs/access.log

deps: ## Install Python dependencies and pull Ollama model
	pip install -q requests
	@if command -v ollama >/dev/null 2>&1; then \
		ollama pull $(OLLAMA_MODEL); \
	else \
		echo "[!] Ollama not found. Install it or switch triage_agent.py to Gemini/OpenAI API."; \
	fi

up: init ## Start ELK + NGINX containers and wait until healthy
	podman compose up -d
	@$(MAKE) --no-print-directory wait

wait: ## Block until Elasticsearch and Kibana are ready
	@echo "[*] Waiting for Elasticsearch ($(ES_URL))..."
	@until curl -sf $(ES_URL) >/dev/null; do sleep 3; done
	@echo "[+] Elasticsearch is up."
	@echo "[*] Waiting for Kibana ($(KIBANA_URL))..."
	@until curl -sf $(KIBANA_URL)/api/status >/dev/null; do sleep 3; done
	@echo "[+] Kibana is up."

kibana-setup: ## Auto-create Kibana Data Views for web-security-logs & ai-triage-audit
	@echo "[*] Creating Kibana Data Views..."
	@curl -sf -X POST "$(KIBANA_URL)/api/data_views/data_view" \
		-H "kbn-xsrf: true" -H "Content-Type: application/json" \
		-d '{"data_view":{"title":"web-security-logs*","name":"Web Security Logs","timeFieldName":"@timestamp"}}' >/dev/null || true
	@curl -sf -X POST "$(KIBANA_URL)/api/data_views/data_view" \
		-H "kbn-xsrf: true" -H "Content-Type: application/json" \
		-d '{"data_view":{"title":"ai-triage-audit*","name":"AI Triage Governance Audit","timeFieldName":"@timestamp"}}' >/dev/null || true
	@echo "[+] Data Views ready at $(KIBANA_URL)/app/discover"

status: ## Check running containers and Elasticsearch indices
	podman compose ps
	@echo ""
	@curl -s "$(ES_URL)/_cat/indices?v"

logs: ## Stream Logstash and NGINX logs in real time
	podman compose logs -f --tail=30 logstash nginx-target

watch-alerts: ## Continuously poll Elasticsearch for HIGH/MEDIUM security alerts
	@echo "[*] Watching Elasticsearch for security alerts (Ctrl+C to stop)..."
	@while true; do \
		clear; \
		echo "=== LIVE ELK SECURITY ALERTS ($$(date +%H:%M:%S)) ==="; \
		curl -s -X POST "$(ES_URL)/web-security-logs/_search" \
			-H "Content-Type: application/json" \
			-d '{"size":5,"sort":[{"@timestamp":{"order":"desc"}}],"query":{"term":{"security_alert.keyword":"true"}}}' \
			| python3 -c "import sys,json; hits=json.load(sys.stdin).get('hits',{}).get('hits',[]); \
			print(f'Total recent alerts: {len(hits)}\n'); \
			[print(f\"[{h['_source'].get('severity')}] {h['_source'].get('alert_category')} | {h['_source'].get('request')}\") for h in hits]" 2>/dev/null || echo "Waiting for web-security-logs index..."; \
		sleep 3; \
	done

traffic-normal: ## Send normal request containing PII to verify Logstash redaction
	@echo "[*] Sending normal traffic with PII/credentials..."
	curl -s "$(TARGET_URL)/login?email=admin@corp.com&password=SuperSecret123" >/dev/null
	@echo "[+] Sent. Verify [REDACTED] fields in Kibana."

attack-sqli: ## Fire simulated SQLi + XSS payloads at NGINX target
	@echo "[*] Firing SQLi (Tautology/Union) and XSS payloads..."
	curl -s "$(TARGET_URL)/search?id=1'%20OR%201=1--&q=UNION%20SELECT%20username,password%20FROM%20users" >/dev/null
	curl -s "$(TARGET_URL)/comment?text=%3Cscript%3Ealert(1)%3C/script%3E" >/dev/null
	@echo "[+] Payloads delivered."

attack-sqlmap: ## Run sqlmap against local NGINX target
	@if command -v sqlmap >/dev/null 2>&1; then \
		sqlmap -u "$(TARGET_URL)/item?id=1" --batch --level=1 --risk=1; \
	else \
		echo "[!] sqlmap not installed locally; sending sqlmap User-Agent probe instead."; \
		curl -s -A "sqlmap/1.8" "$(TARGET_URL)/item?id=1%20AND%201=1--" >/dev/null; \
	fi

attack-all: traffic-normal attack-sqli attack-sqlmap ## Run full traffic + attack simulation sequence

triage: ## Run the interactive AI Triage & Human-in-the-Loop Governance Agent
	python3 triage_agent.py

# ------------------------------------------------------------------------------
# PARALLEL TERMINAL ORCHESTRATION (Live Demo Modes)
# ------------------------------------------------------------------------------

demo-tmux: ## Launch 3-pane parallel demo cockpit in tmux (Alerts | Attacks | AI Triage)
	@command -v tmux >/dev/null 2>&1 || { echo "[!] Install tmux first (apt/brew install tmux) or use 'make demo-parallel'."; exit 1; }
	@tmux kill-session -t $(TMUX_SESSION) 2>/dev/null || true
	tmux new-session -d -s $(TMUX_SESSION) -n "AI-SOC-Demo"
	# Pane 0 (Top-Left): Live Alert Feed
	tmux send-keys -t $(TMUX_SESSION):0.0 "make watch-alerts" C-m
	# Pane 1 (Bottom-Left): Attack Terminal (fires attacks after 2s)
	tmux split-window -v -t $(TMUX_SESSION):0.0
	tmux send-keys -t $(TMUX_SESSION):0.1 "sleep 2 && make attack-all" C-m
	# Pane 2 (Right): Interactive AI Triage & Governance Gate
	tmux split-window -h -t $(TMUX_SESSION):0.0
	tmux send-keys -t $(TMUX_SESSION):0.2 "echo 'Press ENTER after attacks land to run AI Triage...' && read && make triage" C-m
	tmux select-pane -t $(TMUX_SESSION):0.2
	tmux attach-session -t $(TMUX_SESSION)

demo-parallel: ## Fallback without tmux: run logs + attacks in parallel, then interactive triage
	@echo "[*] Starting Logstash stream in background and firing attacks..."
	@(podman compose logs -f --tail=10 logstash &) ; \
	LOG_PID=$$!; \
	trap "kill $$LOG_PID 2>/dev/null || true" EXIT; \
	sleep 2; \
	$(MAKE) --no-print-directory attack-all; \
	sleep 4; \
	kill $$LOG_PID 2>/dev/null || true; \
	echo ""; \
	echo "=== Launching Interactive AI Triage Gate ==="; \
	$(MAKE) --no-print-directory triage

down: ## Stop and remove containers
	podman compose down

clean: down ## Stop containers and wipe local nginx logs
	rm -rf nginx-logs/*