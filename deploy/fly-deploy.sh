#!/usr/bin/env bash
# Deploys this project to Fly.io in one go: creates the app and its volume if they do not exist
# yet, sets the secrets, deploys exactly ONE machine, and checks that it stayed one.
# Safe to run again: the second time it only redeploys.
#
# The GitHub Action in .github/workflows/fly-deploy.yml runs this script; you can also run it
# yourself:  TUNNEL_LINK='backpack://...' FLY_APP_NAME=my-app bash deploy/fly-deploy.sh
#
# Needs flyctl (https://fly.io/docs/flyctl/install/) and a login (`fly auth login`) or FLY_API_TOKEN.
#
# Settings, all through environment variables:
#   TUNNEL_LINK       optional: the BackPack Setup Link, backpack://... (empty: no tunnel, or the
#                     one set earlier)
#   TEST_LINK         optional: a BackPack Connection Test link (backpack://t....); the container
#                     runs the test at start and prints the verdict in the logs (fly logs).
#                     Remove it afterwards:  fly secrets unset TEST_LINK -a <app>
#   PANEL_PASSWORD    password of the BackPack web panel             (recommended)
#   XUI_PASSWORD      password of the 3x-ui panel (user XUI_USERNAME, default admin); without it a
#                     random one is printed in the logs
#   XRAY_PANEL        optional: sanaei (the default: the 3x-ui panel runs here) or rebecca (only
#                     rebecca-node, managed by your Rebecca panel on another server). The app
#                     keeps the value; to switch back, deploy with XRAY_PANEL=sanaei.
#   REBECCA_NODE_BUNDLE  Rebecca only: the "Node install bundle" from the Rebecca panel, e.g.
#                     REBECCA_NODE_BUNDLE="$(cat node_install_bundle.pem)"
#   REBECCA_NODE_TO_MASTER, REBECCA_CONTROL_BOOTSTRAP
#                     Rebecca only, optional: the node connects to the panel (see the README).
#   BACKPACK_WEBUI, BACKPACK_MONITOR
#                     optional: true or false. The app keeps the value.
#   REBECCA_NODE_PORT Rebecca only, optional (default 62050). The app keeps the value.
#   PANEL_PORT        optional: port of the BackPack panel (default 7777). Give it on every deploy.
#   REBECCA_NODE_PUBLIC
#                     Rebecca only, optional: true publishes the node port on a dedicated IPv4
#                     (billed monthly). Give it, and a non-default port, on every deploy.
#   SLIPGATE          optional: yes runs the SlipGate tunnels in this same app (dedicated IPv4,
#                     billed monthly; the panel moves to port 8443), no removes them. Empty keeps.
#   SLIPGATE_DOMAIN, SLIPGATE_USER, SLIPGATE_PASSWORD, SLIPGATE_DISABLE, SLIPGATE_NAIVE_DOMAIN
#                     optional, see slipgate/README.md. The app keeps the values.
#   MASTERDNS, MASTERDNS_DOMAIN, MASTERDNS_ENCRYPTION, MASTERDNS_CONFIG
#                     optional: MasterDnsVPN, part of SlipGate (on unless MASTERDNS=no).
#   GOOSE             optional: yes runs the GooseRelayVPN server on port 9443, no removes it.
#                     Empty keeps. The key is generated and printed in the logs.
#   CTUNNEL_LINK      optional: a ctunnel://... link of a Reverse layer-4 method (C-Tunnel next to
#                     BackPack). The app keeps it; "off" turns it off.
#   CTUNNEL_TEST_LINK optional: a ctunnel-test://... link; runs C-Tunnel's connection test.
#   BPRW_LINK         optional: the bprw://... link of the Iran-side CLI (cli/bprw.py; off turns it off)
#   EZTUNNEL_CODE     optional: the ezt1-... pairing code of a Reverse tunnel made on the Iran server
#                     (EZTunnel next to BackPack). The app keeps it; "off" turns it off.
#   FLY_APP_NAME      app name: lowercase letters, digits and dashes, unique on all of Fly.io
#                     (in GitHub Actions the default is backpack-<repository owner>)
#   FLY_REGION        Fly region code (default: fra; an app that already has machines keeps their region)
#   FLY_ORG           organization the app is created in (default: personal)
#   FLY_VM_MEMORY     memory of the machine in MB: 256, 512, 1024 or 2048 (default: 512).
#                     Fly bills the memory you RESERVE for every second the machine runs, about
#                     $6 per GB per month, so 256 instead of 512 saves about $1.50 a month.
#                     512 is right for the 3x-ui panel (Railway measured ~430 MB average and
#                     ~540 MB peak for 3x-ui + Xray + BackPack). A Rebecca node alone measured
#                     ~125 MB average and ~200 MB peak, so 256 can do there. It is not tested on
#                     Fly.io: if the machine restarts with "out of memory", go back to 512.

set -euo pipefail

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cd "$(dirname "$0")/.."

FLY=$(command -v flyctl || command -v fly || true)
[ -n "$FLY" ] || die "flyctl is not installed: https://fly.io/docs/flyctl/install/"
[ -f fly.toml ] || die "fly.toml is missing in the repository root"
if [ -z "${TUNNEL_LINK:-}" ] && [ -z "${TEST_LINK:-}" ]; then
    say "NOTE: no TUNNEL_LINK. A value set by an earlier deploy stays; a new app runs without a BackPack tunnel."
fi
# A wrong value would keep the container from starting, so stop here instead.
panel=$(printf '%s' "${XRAY_PANEL:-}" | tr -d "[:space:]\"'" | tr '[:upper:]' '[:lower:]')
case "$panel" in
    '') ;;
    sanaei|3x-ui|3xui|x-ui|xui) panel=sanaei ;;
    rebecca|rebecca-node) panel=rebecca ;;
    *) die "XRAY_PANEL is '$XRAY_PANEL'. Use sanaei or rebecca." ;;
esac

# --- settings --------------------------------------------------------------------------------
APP=${FLY_APP_NAME:-}
if [ -z "$APP" ] && [ -n "${GITHUB_REPOSITORY_OWNER:-}" ]; then
    owner=$(printf '%s' "$GITHUB_REPOSITORY_OWNER" | tr '[:upper:]' '[:lower:]' \
            | sed 's/[^a-z0-9]/-/g; s/--*/-/g' | cut -c1-40 | sed 's/^-//; s/-$//')
    APP="backpack-$owner"
fi
[ -n "$APP" ] || die "FLY_APP_NAME is not set. Choose a name (lowercase letters, digits, dashes) that is unique on Fly.io."
printf '%s' "$APP" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$' \
    || die "App name '$APP' is not valid: use lowercase letters, digits and dashes only (at most 63 characters)."

REGION=${FLY_REGION:-fra}
printf '%s' "$REGION" | grep -Eq '^[a-z]{3}$' || die "Region '$REGION' is not a Fly region code (three letters, e.g. fra)."
REGION_GIVEN=no
if [ -n "${FLY_REGION:-}" ]; then REGION_GIVEN=yes; fi
ORG=${FLY_ORG:-personal}

case "$(printf '%s' "${SLIPGATE:-}" | tr '[:upper:]' '[:lower:]')" in
    '') SG=keep ;;
    yes|true|1|on) SG=yes ;;
    no|false|0|off) SG=no ;;
    *) die "SLIPGATE is '$SLIPGATE'. Use yes or no." ;;
esac

case "$(printf '%s' "${GOOSE:-}" | tr '[:upper:]' '[:lower:]')" in
    '') GR=keep ;;
    yes|true|1|on) GR=yes ;;
    no|false|0|off) GR=no ;;
    *) die "GOOSE is '$GOOSE'. Use yes or no." ;;
esac

# Memory is the part of the bill you choose (see FLY_VM_MEMORY above).
VM_MEMORY=${FLY_VM_MEMORY:-512}
if ! printf '%s' "$VM_MEMORY" | grep -Eq '^[0-9]+$' || [ "$VM_MEMORY" -lt 256 ] || [ "$VM_MEMORY" -gt 2048 ] || [ $((VM_MEMORY % 256)) -ne 0 ]; then
    die "FLY_VM_MEMORY is '$VM_MEMORY'. Use 256, 512, 1024 or 2048 (MB)."
fi
if [ "$VM_MEMORY" -lt 512 ] && [ "$panel" != rebecca ]; then
    say "WARNING: FLY_VM_MEMORY=$VM_MEMORY is meant for a Rebecca node (XRAY_PANEL=rebecca). The 3x-ui panel with Xray needs about 430-540 MB: keep 512 for it."
fi

say "App: $APP   region: $REGION   organization: $ORG   memory: ${VM_MEMORY} MB"

# --- 1. the app --------------------------------------------------------------------------------
if "$FLY" status --app "$APP" >/dev/null 2>&1; then
    say "App $APP already exists."
else
    say "Creating app $APP ..."
    "$FLY" apps create "$APP" --org "$ORG" \
        || die "Could not create the app. The name may already be taken on Fly.io (try another FLY_APP_NAME), or the token cannot create apps: use an organization token (fly tokens create org)."
fi

# --- SlipGate on or off: the app remembers it as the secret SLIPGATE_DOMAIN -----------------------
app_secrets=$("$FLY" secrets list --app "$APP" 2>/dev/null || true)
had_domain=no
if grep -qw SLIPGATE_DOMAIN <<<"$app_secrets"; then had_domain=yes; fi
if [ "$SG" = keep ]; then
    SG=$had_domain
    if [ -n "${SLIPGATE_DOMAIN:-}" ]; then SG=yes; fi
fi
if [ "$SG" = yes ]; then
    # 3x-ui, BackPack and ten tunnels together do not fit in 512 MB.
    if [ -z "${FLY_VM_MEMORY:-}" ]; then VM_MEMORY=1024; fi
    if [ -z "${SLIPGATE_DOMAIN:-}" ] && [ "$had_domain" = no ]; then
        SLIPGATE_DOMAIN=example.com
        say "NOTE: no SLIPGATE_DOMAIN: using example.com, which only works for a test."
    fi
    say "SlipGate: on (memory ${VM_MEMORY} MB)"
else
    SLIPGATE_DOMAIN="" SLIPGATE_USER="" SLIPGATE_PASSWORD="" SLIPGATE_DISABLE="" SLIPGATE_NAIVE_DOMAIN=""
    MASTERDNS="" MASTERDNS_DOMAIN="" MASTERDNS_ENCRYPTION="" MASTERDNS_CONFIG=""
    if [ "$had_domain" = yes ]; then
        say "SlipGate: turning it off"
        "$FLY" secrets unset --stage --app "$APP" SLIPGATE_DOMAIN >/dev/null
    fi
fi

# --- GooseRelayVPN on or off: the app remembers it as the secret GOOSE ---------------------------------
had_goose=no
if grep -qw GOOSE <<<"$app_secrets"; then had_goose=yes; fi
[ "$GR" != keep ] || GR=$had_goose
GOOSE=""
if [ "$GR" = yes ]; then
    GOOSE=yes
    say "GooseRelayVPN: on (port 9443)"
elif [ "$had_goose" = yes ]; then
    say "GooseRelayVPN: turning it off"
    "$FLY" secrets unset --stage --app "$APP" GOOSE >/dev/null
fi

# --- region of the machines the app already has ---------------------------------------------------
# A volume only works in the same region as its machine. For an app that already exists (say it
# was created by `fly launch` in iad), follow its machines instead of the default region.
machine_regions() {
    "$FLY" machines list --app "$APP" --json 2>/dev/null | python3 -c '
import json, sys
try:
    print(" ".join(sorted({m["region"] for m in json.load(sys.stdin) if m.get("region")})))
except Exception:
    pass' 2>/dev/null || true
}
if command -v python3 >/dev/null 2>&1; then
    existing=$(machine_regions)
    if [ -n "$existing" ]; then
        if [ "$REGION_GIVEN" = no ]; then
            REGION=${existing%% *}
            say "The app already has a machine in $existing; using region $REGION for the volume."
        elif ! grep -qw "$REGION" <<<"$existing"; then
            die "The app $APP already has a machine in region: $existing, but FLY_REGION is $REGION. The volume must be in the same region as the machine. Either set FLY_REGION to ${existing%% *} (or leave it empty), or remove the old machine first:  fly machine list -a $APP   then   fly machine destroy <id> --force -a $APP"
        fi
    fi
fi

# --- 2. the volume that keeps the panel's database ------------------------------------------------
volumes=$("$FLY" volumes list --app "$APP" 2>/dev/null || true)
if grep -qw xui_data <<<"$volumes"; then
    say "Volume xui_data already exists."
else
    say "Creating volume xui_data in $REGION ..."
    "$FLY" volumes create xui_data --region "$REGION" --size 1 --yes --app "$APP"
fi

# --- 3. secrets (staged: they are applied by the deploy below) -----------------------------------
# The node install bundle has many lines; one line is safer to pass on, and the container reads
# either form.
if [ -n "${REBECCA_NODE_BUNDLE:-}" ]; then
    REBECCA_NODE_BUNDLE=$(printf '%s' "$REBECCA_NODE_BUNDLE" | tr -d '\r' | tr '\n' ' ')
fi
if [ -n "${REBECCA_CONTROL_BOOTSTRAP:-}" ]; then
    REBECCA_CONTROL_BOOTSTRAP=$(printf '%s' "$REBECCA_CONTROL_BOOTSTRAP" | tr -d '\r' | tr '\n' ' ')
fi
secrets=()
set_names=()   # only these are printed: a value may hold a private key
for name in BPRW_LINK TUNNEL_LINK TEST_LINK PANEL_PASSWORD XUI_USERNAME XUI_PASSWORD CTUNNEL_LINK CTUNNEL_TEST_LINK EZTUNNEL_CODE \
            XRAY_PANEL BACKPACK_WEBUI BACKPACK_MONITOR REBECCA_NODE_PORT \
            REBECCA_NODE_BUNDLE REBECCA_NODE_TO_MASTER REBECCA_CONTROL_BOOTSTRAP \
            SLIPGATE_DOMAIN SLIPGATE_USER SLIPGATE_PASSWORD SLIPGATE_DISABLE SLIPGATE_NAIVE_DOMAIN GOOSE \
            MASTERDNS MASTERDNS_DOMAIN MASTERDNS_ENCRYPTION MASTERDNS_CONFIG; do
    if [ -n "${!name:-}" ]; then secrets+=("$name=${!name}"); set_names+=("$name"); fi
done
if [ "${#secrets[@]}" -gt 0 ]; then
    say "Setting secrets: $(IFS=,; printf '%s' "${set_names[*]}")"
    "$FLY" secrets set --stage --app "$APP" "${secrets[@]}" >/dev/null
fi
# (SLIPGATE_PASSWORD is optional: without it one is generated once and kept on the volume.)
if [ -z "${PANEL_PASSWORD:-}" ]; then
    say "NOTE: PANEL_PASSWORD is not set. The BackPack panel then gets a random password at every start,"
    say "      printed in the logs (fly logs). Set it to keep one."
fi

# --- 4. deploy exactly one machine --------------------------------------------------------------------
# A copy of fly.toml carries your app name and region, so the file itself stays untouched.
NODE_PORT=${REBECCA_NODE_PORT:-62050}
PUBLIC=no
case "$(printf '%s' "${REBECCA_NODE_PUBLIC:-}" | tr '[:upper:]' '[:lower:]')" in
    true|1|yes|on) PUBLIC=yes ;;
esac
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
if [ -n "${PANEL_PORT:-}" ]; then
    valid_port "$PANEL_PORT" || die "PANEL_PORT must be a number from 1 to 65535."
fi
if [ "$PUBLIC" = yes ]; then
    [ "$panel" != sanaei ] || die "REBECCA_NODE_PUBLIC=true is only for XRAY_PANEL=rebecca."
    valid_port "$NODE_PORT" || die "REBECCA_NODE_PORT must be a number from 1 to 65535."
    case "$NODE_PORT" in
        80|443|8080|8880|2052|2082|2083|2086|2087|2095|2096|8443|62051|"${PANEL_PORT:-7777}") die "REBECCA_NODE_PORT $NODE_PORT is already used." ;;
    esac
    if [ "$SG" = yes ]; then
        case "$NODE_PORT" in 53|8443|8444|8081) die "REBECCA_NODE_PORT $NODE_PORT is used by SlipGate." ;; esac
    fi
fi
if [ "$GR" = yes ]; then
    [ "${PANEL_PORT:-}" != 9443 ] || die "PANEL_PORT 9443 is used by GooseRelayVPN."
    { [ "$PUBLIC" != yes ] || [ "$NODE_PORT" != 9443 ]; } || die "REBECCA_NODE_PORT 9443 is used by GooseRelayVPN."
fi
CFG=fly.deploy.toml
trap 'rm -f "$CFG"' EXIT
sed -e "s|^app = .*|app = \"$APP\"|" -e "s|^primary_region = .*|primary_region = \"$REGION\"|" \
    -e "s|^\([[:space:]]*memory = \).*|\1\"${VM_MEMORY}mb\"|" fly.toml > "$CFG"
if ! grep -q "^app = \"$APP\"\$" "$CFG" || ! grep -q "^primary_region = \"$REGION\"\$" "$CFG"; then
    die "fly.toml must keep its top-level 'app = ...' and 'primary_region = ...' lines."
fi
grep -q "^[[:space:]]*memory = \"${VM_MEMORY}mb\"\$" "$CFG" || die "fly.toml must keep the 'memory = ...' line of its [[vm]] section."

# The Iran-side CLI writes the cores it uses into its link; cores it does not use are not built.
with_ez=no with_ct=no with_dns=no
cores=$(printf '%s' "${BPRW_LINK:-}" | python3 -I -c 'import base64, json, sys
raw = "".join(sys.stdin.read().split()).strip(chr(34) + chr(39))
if raw.startswith("bprw://"):
    raw = raw[7:]
    print(" ".join(json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))).get("c", [])))' 2>/dev/null || true)
if [ -n "$cores" ]; then
    case " $cores " in *" eztunnel "*) with_ez=yes ;; esac
    case " $cores " in *" ctunnel "*) with_ct=yes ;; esac
    case " $cores " in *" dns "*) with_dns=yes ;; esac
elif [ -n "${BPRW_LINK:-}" ] && [ "$BPRW_LINK" != off ] || grep -qw BPRW_LINK <<<"$app_secrets"; then
    # a link set earlier cannot be read back, so its cores are unknown: build them
    with_ez=yes with_ct=yes with_dns=yes
fi
# EZTunnel of EZTUNNEL_CODE is the same program, whatever the link says.
if [ -n "${EZTUNNEL_CODE:-}" ] || grep -qw EZTUNNEL_CODE <<<"$app_secrets"; then with_ez=yes; fi
# The same for C-Tunnel's own links.
if [ -n "${CTUNNEL_LINK:-}${CTUNNEL_TEST_LINK:-}" ] || grep -qwE 'CTUNNEL_LINK|CTUNNEL_TEST_LINK' <<<"$app_secrets"; then with_ct=yes; fi

# XRAY_PANEL given now, or else left from an earlier deploy (its value cannot be read back).
with_rb=no
if [ "$panel" = rebecca ] || { [ -z "$panel" ] && grep -qw XRAY_PANEL <<<"$app_secrets"; }; then with_rb=yes; fi

args=(deploy --config "$CFG" --app "$APP" --remote-only --ha=false
      --build-arg "WITH_EZTUNNEL=$with_ez" --build-arg "WITH_CTUNNEL=$with_ct" --build-arg "WITH_DNS=$with_dns"
      --build-arg "WITH_SLIPGATE=$SG" --build-arg "WITH_GOOSE=$GR")
# --env and the edited config only last for one deploy, so both always match each other.
if [ -n "${PANEL_PORT:-}" ]; then
    args+=(--env "PANEL_PORT=$PANEL_PORT")
fi
# The public ports: written afresh in place of the ones at the end of fly.toml.
grep -q '^# --- public ports ---$' "$CFG" || die "fly.toml must keep its '# --- public ports ---' line."
sed -i.bak '/^# --- public ports ---$/,$d' "$CFG" && rm -f "$CFG.bak"
service() {  # <protocol> <public port> <internal port> [handlers]
    printf '\n[[services]]\n  protocol = "%s"\n  internal_port = %s\n  auto_stop_machines = "off"\n  auto_start_machines = false\n  min_machines_running = 1\n\n  [[services.ports]]\n    port = %s\n' "$1" "$3" "$2"
    [ -z "${4:-}" ] || printf '    handlers = %s\n' "$4"
}
panel_port=${PANEL_PORT:-7777}
if [ "$SG" = yes ]; then
    case "$panel_port" in 53|80|443) die "PANEL_PORT $panel_port is used by SlipGate." ;; esac
fi
# With SlipGate the panel's public address is port 8443; otherwise it is the panel's own port.
PANEL_PUBLIC=$panel_port
[ "$SG" != yes ] || PANEL_PUBLIC=8443
service tcp "$PANEL_PUBLIC" "$panel_port" '["tls", "http"]' >>"$CFG"
if [ "$SG" = yes ]; then
    { service udp 53 53; service tcp 443 8444; service tcp 80 8081; } >>"$CFG"
fi
# GooseRelayVPN: Fly does the TLS, so Code.gs posts to https://<app>.fly.dev:9443/tunnel
[ "$GR" != yes ] || service tcp 9443 9443 '["tls", "http"]' >>"$CFG"
# The ports Cloudflare proxies (plain HTTP, then HTTPS), for Xray inbounds. No handlers: the bytes
# reach Xray as they are.
CDN_OPEN=""
for p in 80 8080 8880 2052 2082 2086 2095 443 2053 2083 2087 2096 8443; do
    [ "$p" != "$PANEL_PUBLIC" ] || continue
    if [ "$SG" = yes ] && { [ "$p" = 80 ] || [ "$p" = 443 ]; }; then continue; fi
    # 2053 is the 3x-ui panel (Fly does its TLS); a Rebecca node gets it like the other ports
    if [ "$p" = 2053 ] && [ "$with_rb" != yes ]; then service tcp 2053 2053 '["tls", "http"]' >>"$CFG"; continue; fi
    service tcp "$p" "$p" >>"$CFG"
    CDN_OPEN="$CDN_OPEN $p"
done
if [ "$PUBLIC" = yes ]; then
    service tcp "$NODE_PORT" "$NODE_PORT" >>"$CFG"
    args+=(--env REBECCA_NODE_PUBLIC=true)
fi

# --- addresses ---
ips=$("$FLY" ips list --app "$APP" --json)
has_ip() {  # <type>...
    python3 -I -c 'import json,sys
have={str({k.lower(): v for k, v in i.items()}.get("type", "")).lower() for i in json.loads(sys.argv[1]) or []}
sys.exit(0 if have & set(sys.argv[2:]) else 1)' "$ips" "$@"
}
if { [ "$PUBLIC" = yes ] || [ "$SG" = yes ]; } && ! has_ip v4; then
    say "Allocating a dedicated IPv4 (billed monthly) ..."
    "$FLY" ips allocate-v4 --app "$APP" --yes
    ips=$("$FLY" ips list --app "$APP" --json)
fi
# Cloudflare reaches the ports on the app's IPv6 (free); the panel also needs an IPv4 (shared: free).
has_ip v6 || "$FLY" ips allocate-v6 --app "$APP" || say "NOTE: no IPv6 was allocated. Run: fly ips allocate-v6 -a $APP"
has_ip v4 shared_v4 || "$FLY" ips allocate-v4 --shared --app "$APP" || say "NOTE: no IPv4 was allocated. Run: fly ips allocate-v4 --shared -a $APP"
say "Deploying ..."
"$FLY" "${args[@]}"

# --- 5. exactly one machine ---------------------------------------------------------------------------------
# Two machines with one TUNNEL_LINK take the tunnel away from each other, and each would have
# its own panel database (so you would be logged out of the panel all the time).
count_machines() {
    "$FLY" machines list --app "$APP" --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'
}
if command -v python3 >/dev/null 2>&1; then
    n=$(count_machines)
    if [ "$n" -gt 1 ]; then
        say "The app has $n machines; keeping one ..."
        "$FLY" scale count 1 --app "$APP" --yes
        n=$(count_machines)
        [ "$n" -eq 1 ] || die "The app still has $n machines. Run: fly machine list -a $APP  and destroy the extra ones."
    fi
else
    say "NOTE: python3 not found, could not count machines. Check: fly machine list -a $APP (it must show ONE)."
fi

# XRAY_PANEL not given: a value set by an earlier deploy is still on the app. Only the names of
# secrets can be read back, not their values.
names=$("$FLY" secrets list --app "$APP" 2>/dev/null || true)
if [ -z "$panel" ]; then
    if grep -qw XRAY_PANEL <<<"$names"; then panel=earlier; else panel=sanaei; fi
fi
say ""
say "Done."
say "  BackPack panel : https://$APP.fly.dev:$PANEL_PUBLIC/<path>/"
say "  CDN ports      :$CDN_OPEN"
say "  Cloudflare     : add a proxied AAAA record with this app's IPv6 (fly ips list -a $APP)."
if [ "$panel" = rebecca ]; then
    say "  Rebecca node   : no panel here. On the Iran server forward e.g. 127.0.0.1:62060=127.0.0.1:62050 in the tunnel,"
    say "                   then add the node in your Rebecca panel with address 127.0.0.1 and control port 62060."
    if [ -z "${REBECCA_NODE_BUNDLE:-}" ] && ! grep -qw REBECCA_NODE_BUNDLE <<<"$names"; then
        say "  NOTE: REBECCA_NODE_BUNDLE is not set on the app. Unless the volume already holds a bundle, the node does not start."
    fi
else
    say "  3x-ui panel    : https://$APP.fly.dev:2053/"
    say "                   login: XUI_PASSWORD, or the '[3x-ui] new login' line of fly logs -a $APP"
fi
if [ "$PUBLIC" = yes ]; then
    say "  Node port      : public, $NODE_PORT on the app's dedicated IPv4 (fly ips list -a $APP)"
fi
if [ "$SG" = yes ]; then
    ip=$("$FLY" ips list --app "$APP" --json | python3 -c 'import json,sys
for i in json.load(sys.stdin) or []:
    d={k.lower(): v for k, v in i.items()}
    if str(d.get("type","")).lower()=="v4":
        print(d.get("address","")); break')
    dom=${SLIPGATE_DOMAIN:-<your SlipGate domain>}
    say "  SlipGate DNS records:   A ns.$dom -> $ip   |   A ${SLIPGATE_NAIVE_DOMAIN:-$dom} -> $ip"
    say "                          NS t ts s ss v vs r rs .$dom -> ns.$dom"
    say "                          NS ${MASTERDNS_DOMAIN:-m.$dom} -> ns.$dom   (MasterDnsVPN; client file: masterdns-info)"
    say "  SlipGate client configs: fly logs -a $APP  (lines after '[slipgate] Client configs'),"
    say "                          or all at once: fly ssh console -a $APP -C slipgate-links"
fi
if [ "$GR" = yes ]; then
    say "  GooseRelayVPN  : https://$APP.fly.dev:9443/tunnel   (key: the '[goose]' lines of fly logs -a $APP)"
    say "                   Code.gs: https://github.com/kianmhz/GooseRelayVPN/blob/v1.7.1/apps_script/Code.gs (put the address above in RELAY_URLS)"
fi
say "  Panel path     : in the logs, the line '[panel] web panel on port ... under /<path>/'"
say "  Logs           : fly logs -a $APP"
