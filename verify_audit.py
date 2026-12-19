import base64
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ES_URL = os.getenv("ES_URL", "http://localhost:9200")
CERT_DIR = Path("certs")


def fetch_latest_audit() -> tuple[str, dict]:
    query = {"size": 1, "sort": [{"@timestamp": {"order": "desc"}}]}
    resp = requests.post(f"{ES_URL}/ai-triage-audit/_search", json=query, timeout=10)
    resp.raise_for_status()
    hits = resp.json().get("hits", {}).get("hits", [])
    if not hits:
        raise RuntimeError("No documents found in 'ai-triage-audit'. Run 'make triage' first.")
    return hits[0]["_id"], hits[0]["_source"]


def verify(doc: dict) -> tuple[bool, bool]:
    core_record = doc["record"]
    crypto = doc["crypto_integrity"]
    canonical_bytes = json.dumps(core_record, sort_keys=True, separators=(",", ":")).encode("utf-8")

    # 1. Verify HMAC-SHA256 (Message Integrity - Lect 4)
    hmac_key = (CERT_DIR / "hmac.key").read_text(encoding="utf-8").strip().encode("utf-8")
    expected_hmac = hmac.new(hmac_key, canonical_bytes, hashlib.sha256).hexdigest()
    hmac_ok = hmac.compare_digest(expected_hmac, crypto["hmac_sha256"])

    # 2. Verify RSA-PSS Digital Signature (Non-Repudiation - Lect 1 & 6)
    pub_key = serialization.load_pem_public_key((CERT_DIR / "analyst_public.pem").read_bytes())
    sig_bytes = base64.b64decode(crypto["rsa_signature_b64"])
    try:
        pub_key.verify(
            sig_bytes,
            canonical_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        rsa_ok = True
    except InvalidSignature:
        rsa_ok = False

    return hmac_ok, rsa_ok


def main() -> None:
    tamper_test = "--tamper-test" in sys.argv
    doc_id, doc = fetch_latest_audit()

    print(f"\n=== CRYPTOGRAPHIC AUDIT VERIFICATION (doc_id={doc_id}) ===")
    print(f"Analyst  : {doc['record']['analyst_id']}")
    print(f"Decision : {doc['record']['human_approval_status']}")
    print(f"Engine   : {doc['record']['llm_engine']}")

    hmac_ok, rsa_ok = verify(doc)
    print(f"[{'PASS' if hmac_ok else 'FAIL'}] HMAC-SHA256 Integrity Check (Lect 4)")
    print(f"[{'PASS' if rsa_ok else 'FAIL'}] RSA-2048-PSS Non-Repudiation Signature (Lect 1 & 6)")

    if tamper_test:
        print("\n[*] Simulating insider log tampering (flipping APPROVED -> REJECTED)...")
        doc["record"]["human_approval_status"] = "TAMPERED_STATUS"
        t_hmac, t_rsa = verify(doc)
        print(f"[{'PASS' if t_hmac else 'DETECTED'}] Tampered HMAC Check")
        print(f"[{'PASS' if t_rsa else 'DETECTED'}] Tampered RSA Signature Check")

    if not (hmac_ok and rsa_ok):
        sys.exit(1)


if __name__ == "__main__":
    main()