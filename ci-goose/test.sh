#!/bin/bash
# Temporary: builds nothing itself; checks the GooseRelayVPN part of the image end to end.
set -euo pipefail
W=$(mktemp -d); cp ci-goose/fakegoogle.go "$W/"
git clone -q --depth 1 --branch v1.7.1 https://github.com/kianmhz/GooseRelayVPN "$W/src"
(cd "$W/src" && go build -o "$W/client" ./cmd/client)
(cd "$W" && go build -o fakeg fakegoogle.go)
cd "$W"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=www.google.com \
    -addext "subjectAltName=DNS:www.google.com,DNS:script.google.com" 2>/dev/null
sudo ./fakeg >fake.log 2>&1 &
mkdir www && head -c 500000 /dev/urandom >www/blob
python3 -m http.server 8098 --bind 0.0.0.0 -d www >/dev/null 2>&1 &
HOSTIP=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')

start() { docker rm -f bp >/dev/null 2>&1 || true; docker run -d --name bp -p 9443:9443 -v gdata:/etc/x-ui "$@" bp >/dev/null; sleep 20; }
key() { docker exec bp cat /etc/x-ui/goose/key; }

start -e GOOSE=yes -e FLY_APP_NAME=demo
K=$(key)
docker logs bp 2>&1 | grep -F '[goose]' | sed "s/$K/<key>/g"
curl -fsS -o /dev/null -w 'healthz %{http_code}\n' http://127.0.0.1:9443/healthz
docker exec bp goose-info code | grep -c "https://demo.fly.dev:9443/tunnel"

printf '{"socks_host":"127.0.0.1","socks_port":11080,"google_host":"127.0.0.1","sni":"www.google.com","script_keys":["AKfycb%s"],"tunnel_key":"%s"}' "$(printf 'x%.0s' $(seq 66))" "$K" >client.json
SSL_CERT_FILE=c.pem ./client -config client.json >client.log 2>&1 &
sleep 8
curl -fsS -m 60 --noproxy '' --socks5 127.0.0.1:11080 "http://$HOSTIP:8098/blob" -o got
cmp www/blob got && echo "PASS: 500 KB through the tunnel"

start -e GOOSE=yes -e FLY_APP_NAME=demo
[ "$(key)" = "$K" ] && echo "PASS: the key survived a new container"
start
if curl -s -m 5 -o /dev/null http://127.0.0.1:9443/healthz; then echo "FAIL: listening with GOOSE unset"; exit 1; fi
echo "PASS: off without GOOSE"
docker logs bp 2>&1 | grep -ciE 'error' || true
