#!/bin/bash
# goose-info        the tunnel key, the server address and the client settings
# goose-info code   Code.gs for script.google.com, with this server's address filled in
DATA=${GOOSE_DATA:-/etc/x-ui/goose}
[ -s "$DATA/key" ] || { echo "[goose] no key yet: set GOOSE=yes and start the container."; exit 1; }
KEY=$(cat "$DATA/key")

URL=""
if [ -n "${FLY_APP_NAME:-}" ]; then
    URL="https://$FLY_APP_NAME.fly.dev:9443/tunnel"
elif [ "${RAILWAY_TCP_APPLICATION_PORT:-}" = 9443 ]; then
    URL="http://$RAILWAY_TCP_PROXY_DOMAIN:$RAILWAY_TCP_PROXY_PORT/tunnel"
fi

if [ "${1:-}" = code ]; then
    [ -n "$URL" ] || URL="http://YOUR.SERVER:9443/tunnel"
    sed "s|'http://YOUR.VPS.IP:YOUR_SERVER_PORT/tunnel'|'$URL'|" "${GOOSE_CODE:-/usr/local/share/backpack-railway/goose-Code.gs}"
    exit
fi

echo "[goose] tunnel_key : $KEY"
if [ -n "$URL" ]; then
    echo "[goose] RELAY_URLS : $URL   (in Code.gs on script.google.com)"
elif [ -n "${RAILWAY_ENVIRONMENT:-}" ]; then
    echo "[goose] NO PUBLIC ADDRESS: in Railway -> Settings -> Networking add a TCP Proxy for port 9443, then redeploy."
else
    echo "[goose] RELAY_URLS : http://YOUR.SERVER:9443/tunnel"
fi
echo "[goose] Code.gs: https://github.com/kianmhz/GooseRelayVPN/blob/v1.7.1/apps_script/Code.gs  (put the address above in RELAY_URLS)"
echo "[goose] client_config.json: {\"socks_host\":\"127.0.0.1\",\"socks_port\":1080,\"google_host\":\"216.239.38.120\",\"sni\":\"www.google.com\",\"script_keys\":[\"YOUR_DEPLOYMENT_ID\"],\"tunnel_key\":\"$KEY\"}"
