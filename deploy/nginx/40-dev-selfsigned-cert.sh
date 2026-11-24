#!/bin/sh
# Development only: create a self-signed certificate on first start if none is mounted.
# The key is generated inside the nginx_tls volume and never leaves the container host.
set -eu

TLS_DIR=/etc/nginx/tls

if [ -s "$TLS_DIR/server.crt" ] && [ -s "$TLS_DIR/server.key" ]; then
    exit 0
fi

echo "40-dev-selfsigned-cert: no certificate in $TLS_DIR, generating a self-signed one"
umask 077
openssl req -x509 -nodes -days 825 \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$TLS_DIR/server.key" \
    -out "$TLS_DIR/server.crt" 2>/dev/null
chmod 644 "$TLS_DIR/server.crt"
