#!/usr/bin/env bash
# Generate the AWS lab's secrets under .secrets/aws/ (git-ignored):
#   - database passwords and API tokens (synthetic actors)
#   - a private lab CA (30 days) and a server certificate for blueforge.lab and
#     the instance's public IP. The CA key never leaves this machine.
# The lab certificate is NOT publicly trusted; clients verify it with
# lab-ca.crt (see docs/CLOUD_COST_AND_DEPLOYMENT_PLAN.md, certificate strategy).
# usage: scripts/gen-aws-secrets.sh <public-ip>
set -euo pipefail
cd "$(dirname "$0")/.."
IP=${1:?usage: $0 <public-ip>}
python3 -c "import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])" "$IP"
DIR=.secrets/aws
mkdir -p "$DIR"; chmod 700 .secrets "$DIR"; umask 077
gen() { [[ -s "$1" ]] || openssl rand -base64 "$2" | tr -d '\n/+=' > "$1"; }
gen "$DIR/db_admin_password" 32
gen "$DIR/db_app_password" 32
for actor in alice bob mallory; do gen "$DIR/token_$actor" 32; done
: > "$DIR/api_tokens"
for actor in alice bob mallory; do
  printf 'usr_%s:%s\n' "$actor" "$(printf '%s' "$(cat "$DIR/token_$actor")" | openssl dgst -sha256 -r | cut -d' ' -f1)" >> "$DIR/api_tokens"
done
if [[ ! -s "$DIR/lab-ca.key" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=BlueForge Lab CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$DIR/lab-ca.key" -out "$DIR/lab-ca.crt" 2>/dev/null
fi
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=blueforge.lab" \
  -keyout "$DIR/tls.key" -out "$DIR/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:blueforge.lab,IP:%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' "$IP" > "$DIR/tls.ext"
openssl x509 -req -in "$DIR/tls.csr" -CA "$DIR/lab-ca.crt" -CAkey "$DIR/lab-ca.key" -CAcreateserial \
  -days 14 -extfile "$DIR/tls.ext" -out "$DIR/tls.crt" 2>/dev/null
rm -f "$DIR/tls.csr" "$DIR/tls.ext"
openssl verify -CAfile "$DIR/lab-ca.crt" "$DIR/tls.crt"
chmod 0644 "$DIR"/api_tokens "$DIR"/tls.crt "$DIR"/tls.key "$DIR"/db_admin_password "$DIR"/db_app_password "$DIR"/lab-ca.crt
echo "AWS lab secrets ready in $DIR/ (lab-ca.key stays local)"
