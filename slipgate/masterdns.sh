# MasterDnsVPN, next to the SlipGate tunnels. Sourced by entrypoint.sh after the SlipGate links are made.
# The DNS router hands it the queries of its own subdomain.
MD_ON=$(printf '%s' "${MASTERDNS:-yes}" | tr '[:upper:]' '[:lower:]')
case $MD_ON in
    no|off|false|0) MD_ON="" ;;
    yes|on|true|1) MD_ON=1 ;;
    *) die "MASTERDNS is '$MD_ON'. Use yes or no." ;;
esac
if [ -n "$MD_ON" ]; then
    MD_DOMAIN=$(clean_domain "${MASTERDNS_DOMAIN:-m.$DOMAIN}")
    valid_domain "$MD_DOMAIN" || die "MASTERDNS_DOMAIN is not a domain name."
    MD_METHOD=${MASTERDNS_ENCRYPTION:-2}
    case $MD_METHOD in 2|5) len=32 ;; 3) len=16 ;; 4) len=24 ;; *) die "MASTERDNS_ENCRYPTION: 2 (ChaCha20), 3, 4 or 5 (AES-GCM)." ;; esac
    MD_DIR=$DATA/masterdns
    mkdir -p "$MD_DIR"
    # the key is made once and kept on the volume, so clients stay valid across deploys
    if [ "$(tr -d '[:space:]' 2>/dev/null < "$MD_DIR/encrypt_key.txt" | wc -c)" != "$len" ]; then
        head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-"$len" > "$MD_DIR/encrypt_key.txt"
    fi
    MD_KEY=$(tr -d '[:space:]' < "$MD_DIR/encrypt_key.txt")
    sed -e "s|^DOMAIN = .*|DOMAIN = [\"$MD_DOMAIN\"]|" -e 's|^UDP_HOST = .*|UDP_HOST = "127.0.0.1"|' \
        -e 's|^UDP_PORT = .*|UDP_PORT = 5320|' -e "s|^DATA_ENCRYPTION_METHOD = .*|DATA_ENCRYPTION_METHOD = $MD_METHOD|" \
        -e "s|^ENCRYPTION_KEY_FILE = .*|ENCRYPTION_KEY_FILE = \"$MD_DIR/encrypt_key.txt\"|" \
        /usr/local/share/slipgate/masterdns-server.toml > "$MD_DIR/server_config.toml"
    # MASTERDNS_CONFIG: the user's own server settings: a whole server_config.toml, or single
    # "KEY = value" lines (on one line: separated by ";"). What the project manages is kept.
    MD_EXTRA=${MASTERDNS_CONFIG:-}
    [ "$MD_EXTRA" != none ] || MD_EXTRA=""
    MD_EXTRA=${MD_EXTRA//$'\r'/}
    [[ $MD_EXTRA == *$'\n'* ]] || MD_EXTRA=${MD_EXTRA//;/$'\n'}
    while IFS= read -r line; do
        line=$(sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' <<<"$line")
        [[ -n $line && $line != \#* ]] || continue
        [[ $line =~ ^([A-Z0-9_]+)[[:space:]]*=[[:space:]]*(.+)$ ]] || die "MASTERDNS_CONFIG: a line is not KEY = value."
        k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
        case $k in
            DOMAIN|UDP_HOST|UDP_PORT|ENCRYPTION_KEY_FILE|DATA_ENCRYPTION_METHOD)
                say "MasterDnsVPN: $k is set by the project, your value is not used."; continue ;;
        esac
        grep -q "^$k = " "$MD_DIR/server_config.toml" || { say "WARNING: MasterDnsVPN has no setting named $k, ignored."; continue; }
        k=$k v=$v awk 'index($0, ENVIRON["k"] " = ") == 1 { $0 = ENVIRON["k"] " = " ENVIRON["v"] } { print }' \
            "$MD_DIR/server_config.toml" > "$MD_DIR/server_config.tmp"
        mv "$MD_DIR/server_config.tmp" "$MD_DIR/server_config.toml"
        say "MasterDnsVPN setting changed: $k"
    done <<<"$MD_EXTRA"
    sed -e "s|^DOMAINS = .*|DOMAINS = [\"$MD_DOMAIN\"]|" -e "s|^DATA_ENCRYPTION_METHOD = .*|DATA_ENCRYPTION_METHOD = $MD_METHOD|" \
        -e "s|^ENCRYPTION_KEY = .*|ENCRYPTION_KEY = \"$MD_KEY\"|" \
        /usr/local/share/slipgate/masterdns-client.toml > "$MD_DIR/client_config.toml"
    # the client decides how large the answers are; see DNS_MTU in entrypoint.sh
    MD_MTU=220   # fixed on purpose
    sed -i -E "s/^MIN_DOWNLOAD_MTU *=.*/MIN_DOWNLOAD_MTU = 100/; s/^MAX_DOWNLOAD_MTU *=.*/MAX_DOWNLOAD_MTU = $MD_MTU/" "$MD_DIR/client_config.toml"
    grep -qx "MAX_DOWNLOAD_MTU = $MD_MTU" "$MD_DIR/client_config.toml" || die "MasterDnsVPN client config has no MAX_DOWNLOAD_MTU line."
    chgrp -R sgrun "$MD_DIR" && chmod 750 "$MD_DIR" && chmod 640 "$MD_DIR"/*
    # Only the router reads this entry: added after the SlipNet links, which know nothing of it.
    entry="{\"tag\": \"masterdns\", \"transport\": \"dnstt\", \"backend\": \"socks\", \"domain\": \"$MD_DOMAIN\", \"port\": 5320, \"enabled\": true, \"dnstt\": {\"public_key\": \"\"}}"
    sed -i "s|^  \"tunnels\": \[|&$entry${tunnels:+, }|" "$CONF/config.json"
    commands+=("$UNPRIV masterdnsvpn-server -config $MD_DIR/server_config.toml")
    [[ " ${commands[*]} " == *"slipgate dnsrouter serve"* ]] || commands+=("slipgate dnsrouter serve")
    say "DNS record for MasterDnsVPN:  NS  $MD_DOMAIN -> ns.$DOMAIN"
    say "MasterDnsVPN client: domain $MD_DOMAIN, encryption method $MD_METHOD, key $MD_KEY  (full file: masterdns-info)"
fi
