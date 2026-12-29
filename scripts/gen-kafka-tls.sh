#!/usr/bin/env bash
set -euo pipefail
# Git Bash가 -subj의 /CN=…을 Windows 경로로 바꾸지 않게 한다
export MSYS2_ARG_CONV_EXCL='/CN'

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CERT_DIR="$ROOT_DIR/infra/certs"
PASS="changeit" # 로컬 검증 전용 더미 비밀번호
mkdir -p "$CERT_DIR"

cat > "$CERT_DIR/san.cnf" <<'CNF'
[req]
distinguished_name = req_dn
x509_extensions = v3_ext
prompt = no
[req_dn]
CN = kafka
[v3_ext]
subjectAltName = DNS:kafka,DNS:localhost,IP:127.0.0.1
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
CNF

openssl genrsa -out "$CERT_DIR/ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$CERT_DIR/ca.key" -sha256 -days 365 \
  -subj "/CN=ZeroLog-Local-CA" -out "$CERT_DIR/ca.crt" 2>/dev/null

openssl genrsa -out "$CERT_DIR/kafka.key" 2048 2>/dev/null
openssl req -new -key "$CERT_DIR/kafka.key" -subj "/CN=kafka" \
  -out "$CERT_DIR/kafka.csr" 2>/dev/null
openssl x509 -req -in "$CERT_DIR/kafka.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/kafka.crt" -days 365 -sha256 \
  -extfile "$CERT_DIR/san.cnf" -extensions v3_ext 2>/dev/null

openssl pkcs12 -export -in "$CERT_DIR/kafka.crt" -inkey "$CERT_DIR/kafka.key" \
  -certfile "$CERT_DIR/ca.crt" -name kafka \
  -out "$CERT_DIR/kafka.keystore.p12" -passout "pass:${PASS}"

# 컴포즈의 KAFKA_SSL_*_CREDENTIALS가 읽는 파일
printf '%s' "$PASS" > "$CERT_DIR/kafka_key_creds"
printf '%s' "$PASS" > "$CERT_DIR/kafka_keystore_creds"

chmod 644 "$CERT_DIR/kafka_key_creds" "$CERT_DIR/kafka_keystore_creds"
chmod 644 "$CERT_DIR/ca.crt" "$CERT_DIR/kafka.crt" "$CERT_DIR/kafka.keystore.p12"
echo "[OK] Kafka TLS 인증서 생성 완료: $CERT_DIR"
