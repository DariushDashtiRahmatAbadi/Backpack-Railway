#!/bin/bash
# One-shot: builds the C-Tunnel tunnel described by $CTUNNEL_LINK (ctunnel://...), next to BackPack.
# Only the Reverse layer-4 methods work here: they need no network interface or firewall rules.
link=$(printf '%s' "${CTUNNEL_LINK:-}" | tr -d '[:space:]')
case "$(printf '%s' "$link" | tr '[:upper:]' '[:lower:]')" in
    ''|no|off|false|0) echo "[ctunnel] CTUNNEL_LINK is not set - no C-Tunnel."; exit 0 ;;
esac
[ -x /usr/local/bin/ctunnel ] || { echo "[ctunnel] CTUNNEL_LINK is set, but this image was built without C-Tunnel. Build again with WITH_CTUNNEL=yes."; exit 0; }
echo "[ctunnel] applying CTUNNEL_LINK..."
# The links that ctunnel prints carry the tunnel token: keep them out of the log.
out=$(/usr/local/bin/ctunnel apply-link "${CTUNNEL_LINK}" 2>&1)
rc=$?
printf '%s\n' "$out" | grep -v 'ctunnel://' | sed 's/^/[ctunnel] /'
[ "$rc" = 0 ] || echo "[ctunnel] the link was not applied (exit $rc). Use a complete link of a Reverse layer-4 method."
exit "$rc"
