#!/bin/bash
# One-shot: C-Tunnel's connection test, when $CTUNNEL_TEST_LINK (ctunnel-test://...) is set.
[ -n "${CTUNNEL_TEST_LINK:-}" ] || exit 0
[ -x /usr/local/bin/ctunnel ] || { echo "[ctunnel-test] this image was built without C-Tunnel. Build again with WITH_CTUNNEL=yes."; exit 0; }
echo "[ctunnel-test] testing the layer-4 methods; this takes a few minutes..."
/usr/local/bin/ctunnel conntest -only tcp,tcpmux,ws,wsmux,wss,wssmux,udp "${CTUNNEL_TEST_LINK}" 2>&1 | while IFS= read -r line; do printf '[ctunnel-test] %s\n' "$line"; done
