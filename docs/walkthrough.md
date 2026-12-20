# Demo Walkthrough

### 1. Pre-Flight Clean Reset (10 Minutes Before Presenting)

Run these commands on your Ubuntu tower PC to wipe all leftover dev logs and indices so Kibana starts completely spotless:

1. **Reset containers, logs, and indices, then boot fresh:**
```bash
make clean && make up && make kibana-setup

```
2. **Pre-load your local LLM into RTX 2080 VRAM (skip if using `triage_gemini.py`):**
```bash
make warmup

```
3. **Verify everything is healthy:**
```bash
make status

```

4. **Set up your screen for screen-sharing (2 windows only):**
* **Browser:** Open `http://localhost:5601/app/discover`, zoom to **125%**, and switch the search bar from **ES|QL** to **KQL** (prevents empty-index errors before Step 1 runs).
* **Terminal:** Open one clean terminal in the project directory, bump the font size up for readability, and run `clear`.

---

### 2. Live Demo Execution (4–4.5 Minutes, 3 Narrated Steps)

#### Step 1 — Trigger the 4-Stage Intrusion (~45 sec)

In your terminal, run:

```bash
./generate_attack.sh

```

As each stage prints (1-second pause between stages), narrate the story:

* **Stage 0 (Baseline):** Legitimate employee HTTPS login containing email, password, and token.
* **Stage 1 (Initial Access):** Attacker bypasses `/auth` via SQL injection and harvests session tokens.
* **Stage 2 (Privilege Abuse):** Attacker replays the stolen session nonce against `/api/transfer`.
* **Stage 3 (Persistence & Evasion):** Attacker triggers `/uploads/shell.php` with an embedded prompt-injection note.

#### Step 2 — Investigate & Correlate in Kibana (~2 min)

Switch to your browser (**Kibana Discover** → **`Web Security Logs`**) and click **Refresh**:

1. **Expand the `0_Baseline` event:** Point out `ssl_protocol: TLSv1.3`, `ssl_cipher`, `password=[REDACTED]`, `token=[REDACTED]`, and `[REDACTED_EMAIL]`—proving Logstash enforces privacy governance before storage.
2. **Filter `security_alert: true`:** Show the correlated 3-stage intrusion timeline (`1_Initial_Access` → `2_Privilege_Abuse` → `3_Persistence`) linked under the same `client_ip`.

#### Step 3 — Run AI Triage & Close the Audit Loop (~1.5 min)

Switch back to your terminal and run:

```bash
pipenv run python triage_ollama.py # triage_gemini.py

```

1. **Walk through the JSON brief:** Point out the summarized kill chain, `risk_score: HIGH/CRITICAL`, `mitre_mapping`, and `prompt_injection_detected: true` (proving the `<untrusted_logs>` boundary defeated Stage 3's evasion text).
2. **Enforce the Human-in-the-Loop Gate:** Type `y` and press **Enter** to approve the proposed remediation.
3. **Show the Audit Trail:** Switch to Kibana Discover, change the Data View to **`AI Triage Governance Audit`** (`ai-triage-audit*`), and click **Refresh** to show the approved analyst decision stored back in Elasticsearch.

---

### 3. Post-Demo Teardown

After the Q&A ends:

```bash
make down
make clean # wipe the generated certs and logs

```
