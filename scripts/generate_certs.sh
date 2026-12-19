#!/usr/bin/env bash
set -euo pipefail

CERT_DIR="certs"
mkdir -p "${CERT_DIR}"

echo "[*] Generating Local Root CA..."
openssl genrsa -out "${CERT_DIR}/ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "${CERT_DIR}/ca.key" -sha256 -days 365 \
  -subj "/O=Enterprise-SOC-Lab/CN=Local-SOC-Root-CA" \
  -out "${CERT_DIR}/ca.crt"

echo "[*] Generating NGINX TLS Server Certificate (SAN: localhost, 127.0.0.1)..."
openssl genrsa -out "${CERT_DIR}/server.key" 2048 2>/dev/null
openssl req -new -key "${CERT_DIR}/server.key" \
  -subj "/O=Enterprise-SOC-Lab/CN=localhost" \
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

chmod 644 "${CERT_DIR}/ca.crt" "${CERT_DIR}/server.crt" "${CERT_DIR}/server.key"
chmod 600 "${CERT_DIR}/ca.key"
echo "[+] TLS certificates ready in ./${CERT_DIR}/"