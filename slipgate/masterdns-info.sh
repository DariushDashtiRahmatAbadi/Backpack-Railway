#!/bin/sh
# The MasterDnsVPN client file of this app (it contains the key).
cat /etc/x-ui/slipgate/masterdns/client_config.toml 2>/dev/null || echo "MasterDnsVPN is off or has not started on this machine (see the logs)."
