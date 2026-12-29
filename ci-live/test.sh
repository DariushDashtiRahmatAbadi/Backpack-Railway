#!/bin/bash
# Temporary: deploys a throwaway Fly app without TUNNEL_LINK and tests it for real.
set -uo pipefail
FAILS=0
ok()   { echo "PASS: $*"; }
bad()  { echo "FAIL: $*"; FAILS=$((FAILS+1)); }
rsh()  { flyctl ssh console -a "$APP" -C "$1" 2>/dev/null | tr -d '\r'; }
URL="https://$APP.fly.dev"
PANEL_PASSWORD=$(openssl rand -hex 12); echo "::add-mask::$PANEL_PASSWORD"; export PANEL_PASSWORD

echo "== 1. deploy a new app with no TUNNEL_LINK"
GOOSE=yes XRAY_PANEL=sanaei bash fly-deploy.sh && ok "deploy" || { bad "deploy"; exit 1; }
sleep 30
KEY=$(rsh "cat /etc/x-ui/goose/key" | grep -oE '^[0-9a-f]{64}' | head -1)
[ -n "$KEY" ] && { echo "::add-mask::$KEY"; ok "key generated"; } || bad "no key"

echo "== 2. services"
rsh "supervisorctl status"
flyctl logs -a "$APP" --no-tail 2>/dev/null | grep -E '\[goose\]|\[tunnel-setup\]|TUNNEL_LINK' | sed -E 's/[0-9a-f]{64}/<key>/g' | head -20
code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' "$URL:9443/healthz"); [ "$code" = 200 ] && ok "goose healthz 200" || bad "goose healthz $code"
code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' "$URL:7777/"); [ "$code" != 000 ] && ok "BackPack panel answers ($code)" || bad "BackPack panel unreachable"
code=$(rsh "curl -s -m 10 -o /dev/null -w %{http_code} http://127.0.0.1:2053/" | grep -oE '[0-9]{3}' | tail -1); case "$code" in 200|30?) ok "3x-ui answers ($code)";; *) bad "3x-ui $code";; esac

echo "== 3. traffic through GooseRelay on Fly"
W=$(mktemp -d); cp ci-live/fakegoogle.go "$W/"
git clone -q --depth 1 --branch v1.7.1 https://github.com/kianmhz/GooseRelayVPN "$W/src"
(cd "$W/src" && go build -o "$W/client" ./cmd/client) && (cd "$W" && go build -o fakeg fakegoogle.go) || bad "build"
cd "$W"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=www.google.com \
    -addext "subjectAltName=DNS:www.google.com,DNS:script.google.com" 2>/dev/null
sudo TARGET="$URL:9443/tunnel" ./fakeg >fake.log 2>&1 &
printf '{"socks_host":"127.0.0.1","socks_port":11080,"google_host":"127.0.0.1","sni":"www.google.com","script_keys":["AKfycb%s"],"tunnel_key":"%s"}' "$(printf 'x%.0s' $(seq 66))" "$KEY" >client.json
SSL_CERT_FILE=c.pem ./client -config client.json >client.log 2>&1 &
sleep 10
via() { curl -s -m 90 --socks5-hostname 127.0.0.1:11080 "$@"; }
mine=$(curl -s -m 20 https://api.ipify.org); theirs=$(via https://api.ipify.org)
[ -n "$theirs" ] && [ "$theirs" != "$mine" ] && ok "traffic exits from Fly, not from the runner" || bad "exit IP"
F=https://raw.githubusercontent.com/kianmhz/GooseRelayVPN/v1.7.1/apps_script/Code.gs
curl -fsS "$F" -o direct; via -f "$F" -o tunneled; cmp -s direct tunneled && ok "file matches ($(wc -c <direct) bytes)" || bad "file differs"
via -f -o big -w 'download: %{size_download} bytes in %{time_total}s\n' "https://speed.cloudflare.com/__down?bytes=2000000" && [ "$(stat -c%s big)" = 2000000 ] && ok "2 MB download" || bad "2 MB download"
cd - >/dev/null

echo "== 4. restart and redeploy without any link"
id=$(flyctl machines list -a "$APP" --json | jq -r '.[0].id')
flyctl machine restart "$id" -a "$APP" >/dev/null && sleep 30
[ "$(rsh 'cat /etc/x-ui/goose/key' | grep -oE '^[0-9a-f]{64}' | head -1)" = "$KEY" ] && ok "key kept after restart" || bad "key changed"
PANEL_PASSWORD= bash fly-deploy.sh >/dev/null && ok "redeploy with nothing set" || bad "redeploy"
sleep 20
[ "$(flyctl machines list -a "$APP" --json | jq length)" = 1 ] && ok "one machine" || bad "machine count"
code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' "$URL:9443/healthz"); [ "$code" = 200 ] && ok "goose still on" || bad "goose $code"

echo "== result: $FAILS failures"
exit $((FAILS > 0))
