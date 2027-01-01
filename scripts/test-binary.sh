#!/bin/sh
# Runs a built bprw on a bare distribution: download, link, a tunnel test and a permanent
# tunnel against an agent on the same machine.   usage: test-binary.sh dist/NAME
set -eu
if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -qq -y openssl ca-certificates curl >/dev/null
elif command -v dnf >/dev/null; then dnf install -q -y openssl ca-certificates >/dev/null
else apk add --no-cache openssl ca-certificates curl >/dev/null; fi
cp "$1" /tmp/bprw-bin && chmod +x /tmp/bprw-bin
b=/tmp/bprw-bin
$b --version
export BPRW_DATA=/tmp/iran
$b install --cores backpack
link=$(/usr/local/bin/bprw link --host 127.0.0.1 | sed -n 's/^BPRW_LINK=//p')
BPRW_DATA=/tmp/kharej BPRW_BIN=/tmp/iran/bin /usr/local/bin/bprw agent --link "$link" >/tmp/agent.log 2>&1 &
sleep 3
$b test --only backpack/tcp | tee /tmp/test.log
grep -E "backpack/tcp .*OK" /tmp/test.log || { cat /tmp/agent.log; exit 1; }
$b apply backpack/tcp --ports 18450=8880
$b daemon >/tmp/daemon.log 2>&1 &
sleep 15
# the tunnel's own process (the program starting itself) listens on the forwarded port
grep -qi ":$(printf %04X 18450) " /proc/net/tcp /proc/net/tcp6 || { cat /tmp/daemon.log /tmp/iran/logs/* ; exit 1; }
echo "PASS $1"
