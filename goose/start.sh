#!/bin/bash
# GooseRelayVPN exit server (GOOSE=yes). https://github.com/kianmhz/GooseRelayVPN
# The tunnel key is generated once and kept on the volume, so client configs survive a deploy.
set -euo pipefail
DATA=${GOOSE_DATA:-/etc/x-ui/goose}
CONFIG=${GOOSE_CONFIG:-/run/goose-server.json}
mkdir -p "$DATA"
umask 077
if ! grep -qsE '^[0-9a-f]{64}$' "$DATA/key"; then
    python3 -I -c 'import secrets; print(secrets.token_hex(32))' >"$DATA/key"
    echo "[goose] a new tunnel key was generated."
fi
printf '{"server_host":"0.0.0.0","server_port":9443,"tunnel_key":"%s"}\n' "$(cat "$DATA/key")" >"$CONFIG"
"${GOOSE_INFO:-/usr/local/bin/goose-info}"
exec "${GOOSE_SERVER:-/usr/local/bin/goose-server}" -config "$CONFIG"
