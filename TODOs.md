# CS634 Network Security Project — Delivery Checklist (Due: Sun Dec 20)

**Project:** Designing an AI-Augmented SOC & Governance Architecture Using the ELK Stack  
**Deliverables:** 20-Page Report + 10-Minute Presentation (with Live Demo)

---

## Phase 1: Lab Build & Freeze

### 1.1 Workspace & Prerequisites
- [ ] Create project directory structure (`elk-ai-soc/`, `logstash/pipeline/`, `nginx/`, `certs/`, `nginx-logs/`)
- [ ] Verify Docker & Docker Compose are running with at least 4–6 GB RAM allocated
- [ ] Verify native Ollama is installed and pull fast demo model (`ollama pull llama3.2:1b` or `llama3.2`) — *or* confirm Gemini API key if using API fallback
- [ ] Verify `openssl`, `curl`, `python3`, `tmux` (optional), and Python `requests` + `cryptography` packages are installed

### 1.2 Cryptography & Transport Security (`01.pdf`, `04.pdf`, `05.pdf`, `06.pdf`)
- [ ] Create `make certs` script to generate:
  - [ ] Local Root CA key & X.509 certificate (`ca.key`, `ca.crt`)
  - [ ] NGINX server key, CSR, and CA-signed X.509 certificate (`server.key`, `server.crt`)
  - [ ] SOC Analyst RSA keypair (`analyst_private.pem`, `analyst_public.pem`) for non-repudiation signing
- [ ] Configure `nginx/default.conf` to serve HTTPS on `:8443` with custom log format capturing `$ssl_protocol` and `$ssl_cipher`

### 1.3 ELK Stack & Detection Pipeline (`02.pdf`, `06.pdf`, `07.pdf`, `08.pdf`, Stallings Ch. 9)
- [ ] Finalize `docker-compose.yml` (Elasticsearch 9.6, Kibana 9.6, Logstash 9.6, HTTPS NGINX target)
- [ ] Finalize `logstash/pipeline/logstash.conf`:
  - [ ] Parse NGINX access logs + TLS protocol/cipher fields
  - [ ] Add PII/secret redaction (`password`, `token`, `api_key`, `email`)
  - [ ] Add `08.pdf` SQLi subtype rules (Tautology, Union, Piggy-backed, Alternate Encoding)
  - [ ] Add `06.pdf` Replay Attack detection rule
  - [ ] Add `07.pdf` Trojan/Web-shell dropper detection rule
- [ ] Start stack (`make up`) and auto-create Kibana Data Views (`make kibana-setup`) for `web-security-logs` and `ai-triage-audit`

### 1.4 AI Triage Agent & Governance Gate (`01.pdf`, `04.pdf`, CISSP)
- [ ] Finalize `ai_triage_agent.py`:
  - [ ] Fetch recent `HIGH`/`MEDIUM` alerts from Elasticsearch
  - [ ] Wrap untrusted logs in `<untrusted_logs>` delimiters (MITRE ATLAS prompt-injection defense)
  - [ ] Enforce CS634-aligned JSON output (`osi_x800_attack_type`, `course_topic_match`, `security_service_violated`, `mitre_attack_and_atlas`, `proposed_remediation`)
  - [ ] Implement interactive Human-in-the-Loop approval gate (`y/n`)
  - [ ] Compute HMAC-SHA256 digest + RSA digital signature of the audit record and index into `ai-triage-audit`
- [ ] Add `make verify-audit` target to cryptographically verify the latest `ai-triage-audit` signature & HMAC

### 1.5 End-to-End Verification & Screenshot Capture
- [ ] Run full `make attack-all` burst (Normal PII traffic, 4 SQLi subtypes, Replay, Trojan probe, Prompt Injection payload)
- [ ] Verify Kibana Discover shows `[REDACTED]` fields, TLS cipher metadata, and categorized `HIGH` alerts
- [ ] Run `make triage` + `make verify-audit` and confirm end-to-end execution takes **< 4.5 minutes**
- [ ] Capture clean, high-resolution screenshots for the 20-page report:
  - [ ] OpenSSL CA + X.509 cert chain inspection (`openssl x509 -text`)
  - [ ] Terminal attack burst (`make attack-all`)
  - [ ] Kibana `web-security-logs` showing PII redaction + TLS fields + SQLi/Replay/Trojan alerts
  - [ ] AI Triage JSON output + Human-in-the-Loop prompt
  - [ ] `make verify-audit` cryptographic verification output + Kibana `ai-triage-audit` view
- [ ] Record a 2-minute backup video of the working demo (safety net in case of projector/laptop hiccup)

---

## Phase 2: 20-Page Report Drafting (Sat Dec 19 — Morning/Afternoon)

- [ ] **Pages 1–3 — Executive Summary & Problem Statement:** SOC alert fatigue, SIEM evolution, Security Trinity (`02.pdf`), project objectives
- [ ] **Pages 4–7 — Theoretical Foundations & ELK Architecture:**
  - [ ] Course-to-Architecture Alignment Matrix (`01.pdf`–`08.pdf`)
  - [ ] Stallings Ch. 9 Distributed IDS mapping (HAR → Logstash/ECS, Central Manager → ES, Expert System → LLM)
  - [ ] OSI X.800 Services & Mechanisms mapping + ELK vs. Splunk/Wazuh comparison
- [ ] **Pages 8–11 — AI-Integrated Architecture & Cryptographic Governance:**
  - [ ] End-to-end architecture diagram
  - [ ] X.509/TLS transport security (`05.pdf`, `06.pdf`) & PII redaction pipeline
  - [ ] HMAC-SHA256 log integrity (`04.pdf`) & RSA digital signature non-repudiation (`01.pdf`, `06.pdf`)
  - [ ] Human-in-the-Loop gate & Elastic 9.6 AlertZero / CISSP Domains 1, 6, 7 alignment
- [ ] **Pages 12–16 — Hands-On Implementation & Case Study:**
  - [ ] Docker Compose, OpenSSL cert script, Logstash pipeline, and Python AI agent walkthrough
  - [ ] Annotated screenshots from Phase 1.5
- [ ] **Pages 17–20 — Risk Assessment, Limitations & Conclusion:**
  - [ ] Indirect prompt injection via poisoned logs (MITRE ATLAS), LLM hallucinations, latency/cost trade-offs
  - [ ] Production hardening roadmap (enabling ES mTLS + RBAC, KMS/HSM key management)
  - [ ] References (Stallings, CS634 lectures, Elastic 9.6 docs, NIST AI RMF, OWASP LLM Top 10)
- [ ] Proofread, check page count (~20 pages), and export final PDF

---

## Phase 3: 10-Minute Slide Deck & Rehearsal (Sat Dec 19 — Evening)

- [ ] Build **8–9 focused slides** (max ~30–40 seconds per slide so 4.5 min stays free for the live demo):
  - [ ] Slide 1: Title & Value Proposition
  - [ ] Slide 2: Problem Statement (Alert Fatigue & Security Trinity)
  - [ ] Slide 3: Reference Architecture (ELK + AI mapped to Stallings Ch. 9 & OSI X.800)
  - [ ] Slide 4: CS634 Course Alignment Matrix (Attacks + Crypto Controls)
  - [ ] Slide 5: Governance & AI Security Guardrails (PII Redaction, Prompt Isolation, RSA Non-Repudiation)
  - [ ] Slide 6: **LIVE DEMO TRANSITION** (4-step roadmap on screen while switching to terminal/browser)
  - [ ] Slide 7: Risk Assessment & Production Hardening (MITRE ATLAS, ES TLS/RBAC)
  - [ ] Slide 8: Conclusion & Enterprise/CISSP Takeaway
- [ ] Run **Dry Run #1** with a 10-minute timer (trim talking points if over 9:30)
- [ ] Run **Dry Run #2** using exact presentation commands (`make demo-tmux`)

---

## Phase 4: Presentation Day Pre-Flight (Sun Dec 20 — 15 Mins Before Presenting)

- [ ] Plug laptop into power (Docker + Ollama drain battery fast)
- [ ] Run `make up && make kibana-setup` and confirm all 4 containers are healthy
- [ ] Pre-warm Ollama (`ollama run llama3.2:1b "ready"` or 1 test triage) so the model is loaded in memory
- [ ] Open Kibana (`http://localhost:5601/app/discover`) in browser, set zoom to 125% for projector readability
- [ ] Increase terminal font size for `tmux` cockpit readability
- [ ] Keep backup demo video open in a minimized player just in case
- [ ] Submit 20-page report PDF & deliver 10-minute presentation