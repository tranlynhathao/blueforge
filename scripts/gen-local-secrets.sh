#!/usr/bin/env bash
# Generates local-only secrets under .secrets/ (git-ignored). Re-running keeps
# existing files unless --force is given, except the TLS certificate, which is
# replaced when it has under RENEW_BEFORE_DAYS left. Nothing here is used in AWS.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=.secrets
FORCE=${1:-}
mkdir -p "$DIR"
chmod 700 "$DIR"
umask 077

gen() { [[ -s "$1" && "$FORCE" != "--force" ]] || openssl rand -base64 "$2" | tr -d '\n/+=' > "$1"; }

gen "$DIR/db_admin_password" 32
gen "$DIR/db_app_password" 32
for actor in alice bob mallory; do gen "$DIR/token_$actor" 32; done

: > "$DIR/api_tokens"
for actor in alice bob mallory; do
  digest=$(printf '%s' "$(cat "$DIR/token_$actor")" | openssl dgst -sha256 -r | cut -d' ' -f1)
  echo "usr_$actor:$digest" >> "$DIR/api_tokens"
done

# The certificate lasts 30 days and TLS-001 asks for 7 remaining, so a lab kept
# for more than three weeks needs a new one. It is renewed alone: --force would
# also replace the passwords the database volume was initialised with.
RENEW_BEFORE_DAYS=10
cert_is_current() {
  [[ -s "$DIR/tls.crt" && -s "$DIR/tls.key" ]] &&
    openssl x509 -checkend $((RENEW_BEFORE_DAYS * 86400)) -noout -in "$DIR/tls.crt" >/dev/null 2>&1
}
if [[ "$FORCE" == "--force" ]] || ! cert_is_current; then
  if [[ -s "$DIR/tls.crt" && "$FORCE" != "--force" ]]; then
    echo "the TLS certificate has under $RENEW_BEFORE_DAYS days left: renewing it"
  fi
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=blueforge.local" -addext "subjectAltName=DNS:blueforge.local,DNS:localhost,IP:127.0.0.1" \
    -keyout "$DIR/tls.key" -out "$DIR/tls.crt" 2>/dev/null
fi
# Containers run as non-root UIDs and read these through bind mounts; the
# directory stays 0700 so other host users cannot traverse it.
chmod 0644 "$DIR"/api_tokens "$DIR"/tls.crt "$DIR"/tls.key "$DIR"/db_admin_password "$DIR"/db_app_password
echo "local secrets ready in $DIR/"
