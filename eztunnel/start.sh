#!/bin/bash
# Runs the EZTunnel tunnel described by $EZTUNNEL_CODE (the ezt1-... pairing code made on the Iran
# server), next to BackPack. The container is the Foreign side of a Reverse tunnel: it dials Iran.
code=$(printf '%s' "${EZTUNNEL_CODE:-}" | tr -d '[:space:]')
case "$(printf '%s' "$code" | tr '[:upper:]' '[:lower:]')" in
    ''|no|off|false|0) echo "[eztunnel] EZTUNNEL_CODE is not set - no EZTunnel."; exit 3 ;;
esac
config=/run/eztunnel/config.json
mkdir -p -m 0700 /run/eztunnel
rm -f "$config"
# The code holds the tunnel key: it is passed in the environment and never printed.
# A code that cannot be used will not get better by trying again, so this ends with exit 3,
# which supervisord does not restart. Any other end of eztunnel is started again.
[ -x /usr/local/bin/ez-config ] || { echo "[eztunnel] EZTUNNEL_CODE is set, but this image was built without EZTunnel. Build again with WITH_EZTUNNEL=yes."; exit 3; }
if ! out=$(EZTUNNEL_CODE="$code" /usr/local/bin/ez-config "$config" 2>&1); then
    printf '%s\n' "$out" | sed 's/ezt1-[A-Za-z0-9_=-]*/ezt1-***/g; s/^/[eztunnel] /'
    echo "[eztunnel] EZTUNNEL_CODE was not applied. Make a Reverse tunnel on the Iran server and paste its whole code."
    exit 3
fi
printf '%s\n' "$out" | sed 's/^/[eztunnel] /'
unset EZTUNNEL_CODE
exec /usr/local/bin/eztunnel --config "$config"
