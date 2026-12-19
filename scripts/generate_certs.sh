#!/usr/bin/env bash
set -euo pipefail

CERT_DIR="certs"
mkdir -p "${CERT_DIR}"

echo "[*] Generating Local Root CA (X.509)..."
openssl genrsa -out "${CERT_DIR}/ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "${CERT_DIR}/ca.key" -sha256 -days 365 \
  -subj "/C=EG/O=CS634-SOC-Lab/CN=CS634-Local-Root-CA" \
  -out "${CERT_DIR}/ca.crt"

echo "[*] Generating NGINX Server Key, CSR & CA-Signed X.509 v3 Cert..."
openssl genrsa -out "${CERT_DIR}/server.key" 2048 2>/dev/null
openssl req -new -key "${CERT_DIR}/server.key" \
  -subj "/C=EG/O=CS634-SOC-Lab/CN=localhost" \
  -out "${CERT_DIR}/server.csr"

cat > "${CERT_DIR}/server_ext.cnf" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF

openssl x509 -req -in "${CERT_DIR}/server.csr" \
  -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" -CAcreateserial \
  -out "${CERT_DIR}/server.crt" -days 365 -sha256 \
  -extfile "${CERT_DIR}/server_ext.cnf" 2>/dev/null

echo "[*] Generating SOC Analyst RSA-2048 Keypair (Non-Repudiation)..."
openssl genrsa -out "${CERT_DIR}/analyst_private.pem" 2048 2>/dev/null
openssl rsa -in "${CERT_DIR}/analyst_private.pem" -pubout \
  -out "${CERT_DIR}/analyst_public.pem" 2>/dev/null

echo "[*] Generating 256-bit HMAC-SHA256 Secret Key (Integrity)..."
openssl rand -hex 32 > "${CERT_DIR}/hmac.key"

chmod 644 "${CERT_DIR}/ca.crt" "${CERT_DIR}/server.crt" "${CERT_DIR}/server.key" "${CERT_DIR}/analyst_public.pem"
chmod 600 "${CERT_DIR}/ca.key" "${CERT_DIR}/analyst_private.pem" "${CERT_DIR}/hmac.key"

echo "[+] All PKI, RSA, and HMAC artifacts created in ./${CERT_DIR}/"