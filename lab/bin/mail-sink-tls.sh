#!/bin/sh
# Writes a throwaway CA and a server certificate for the lab mail sink into DIR (M2a-F5 S4):
#   DIR/ca.pem  what the server trusts (ACTIVEDIQ_EGRESS_CA_FILE)
#   DIR/tls.crt, DIR/tls.key  what the sink presents on STARTTLS (SAN localhost and 127.0.0.1)
# Generated per run, never committed (lab/mail-tls* is git-ignored). Needs openssl.
set -eu
dir=${1:?usage: mail-sink-tls.sh DIR}
mkdir -p "$dir"
chmod 700 "$dir"
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=activeDIQ lab mail CA" -keyout "$dir/ca.key" -out "$dir/ca.pem" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" \
  -keyout "$dir/tls.key" -out "$dir/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$dir/ext.cnf"
openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 2 \
  -extfile "$dir/ext.cnf" -out "$dir/tls.crt" 2>/dev/null
rm -f "$dir/tls.csr" "$dir/ext.cnf" "$dir/ca.srl"
# The sink container reads these as root; keep the private keys owner-only, the public parts readable.
chmod 644 "$dir/ca.pem" "$dir/tls.crt" "$dir/tls.key"
