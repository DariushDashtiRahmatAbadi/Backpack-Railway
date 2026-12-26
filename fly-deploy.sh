#!/usr/bin/env bash
# Deploys this project to Fly.io in one go: creates the app and its volume if they do not exist
# yet, sets the secrets, deploys exactly ONE machine, and checks that it stayed one.
# Safe to run again: the second time it only redeploys.
#
# The GitHub Action in .github/workflows/fly-deploy.yml runs this script; you can also run it
# yourself:  TUNNEL_LINK='backpack://...' FLY_APP_NAME=my-app bash fly-deploy.sh
#
# Needs flyctl (https://fly.io/docs/flyctl/install/) and a login (`fly auth login`) or FLY_API_TOKEN.
#
# Settings, all through environment variables:
#   TUNNEL_LINK       (required, unless TEST_LINK is set) the BackPack Setup Link, backpack://...
#   TEST_LINK         optional: a BackPack Connection Test link (backpack://t....); the container
#                     runs the test at start and prints the verdict in the logs (fly logs).
#                     Remove it afterwards:  fly secrets unset TEST_LINK -a <app>
#   PANEL_PASSWORD    password of the BackPack web panel             (recommended)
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
#   CDN_PORTS         optional: yes publishes the 13 ports Cloudflare proxies, so Xray inbounds can sit
#                     behind the CDN (the BackPack panel moves to port 7777), no removes them. Empty keeps.
#   SLIPGATE          optional: yes runs the SlipGate tunnels in this same app (dedicated IPv4,
#                     billed monthly; the panel moves to port 8443), no removes them. Empty keeps.
#   SLIPGATE_DOMAIN, SLIPGATE_USER, SLIPGATE_PASSWORD, SLIPGATE_DISABLE, SLIPGATE_NAIVE_DOMAIN
#                     optional, see slipgate/README.md. The app keeps the values.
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

cd "$(dirname "$0")"

FLY=$(command -v flyctl || command -v fly || true)
[ -n "$FLY" ] || die "flyctl is not installed: https://fly.io/docs/flyctl/install/"
[ -f fly.toml ] || die "fly.toml is missing next to this script"
if [ -z "${TUNNEL_LINK:-}" ] && [ -z "${TEST_LINK:-}" ]; then
    die "TUNNEL_LINK is empty. Put your BackPack Setup Link (backpack://...) in it (or a Connection Test link in TEST_LINK to only test)."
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

case "$(printf '%s' "${CDN_PORTS:-}" | tr '[:upper:]' '[:lower:]')" in
    '') CDN=keep ;;
    yes|true|1|on) CDN=yes ;;
    no|false|0|off) CDN=no ;;
    *) die "CDN_PORTS is '$CDN_PORTS'. Use yes or no." ;;
esac
# The ports Cloudflare proxies: plain HTTP, then HTTPS.
CDN_LIST="80 8080 8880 2052 2082 2086 2095 443 2053 2083 2087 2096 8443"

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
    if [ "$had_domain" = yes ]; then
        say "SlipGate: turning it off"
        "$FLY" secrets unset --stage --app "$APP" SLIPGATE_DOMAIN >/dev/null
    fi
fi

# --- CDN ports on or off: the app remembers it as the secret CDN_PORTS ---------------------------
had_cdn=no
if grep -qw CDN_PORTS <<<"$app_secrets"; then had_cdn=yes; fi
if [ "$CDN" = keep ]; then CDN=$had_cdn; fi
if [ "$CDN" = yes ]; then
    CDN_PORTS=yes
    say "CDN ports: on"
else
    CDN_PORTS=""
    if [ "$had_cdn" = yes ]; then
        say "CDN ports: turning them off"
        "$FLY" secrets unset --stage --app "$APP" CDN_PORTS >/dev/null
    fi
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
for name in TUNNEL_LINK TEST_LINK PANEL_PASSWORD \
            XRAY_PANEL BACKPACK_WEBUI BACKPACK_MONITOR REBECCA_NODE_PORT CDN_PORTS \
            REBECCA_NODE_BUNDLE REBECCA_NODE_TO_MASTER REBECCA_CONTROL_BOOTSTRAP \
            SLIPGATE_DOMAIN SLIPGATE_USER SLIPGATE_PASSWORD SLIPGATE_DISABLE SLIPGATE_NAIVE_DOMAIN; do
    if [ -n "${!name:-}" ]; then secrets+=("$name=${!name}"); set_names+=("$name"); fi
done
say "Setting secrets: $(IFS=,; printf '%s' "${set_names[*]}")"
"$FLY" secrets set --stage --app "$APP" "${secrets[@]}" >/dev/null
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
        80|443|62051|"${PANEL_PORT:-7777}") die "REBECCA_NODE_PORT $NODE_PORT is already used." ;;
    esac
    if [ "$SG" = yes ]; then
        case "$NODE_PORT" in 53|8443|8444|8081) die "REBECCA_NODE_PORT $NODE_PORT is used by SlipGate." ;; esac
    fi
    if [ "$CDN" = yes ] && grep -qw "$NODE_PORT" <<<"$CDN_LIST"; then
        die "REBECCA_NODE_PORT $NODE_PORT is one of the CDN ports. Pick another."
    fi
fi
CFG=fly.deploy.toml
trap 'rm -f "$CFG"' EXIT
sed -e "s|^app = .*|app = \"$APP\"|" -e "s|^primary_region = .*|primary_region = \"$REGION\"|" \
    -e "s|^\([[:space:]]*memory = \).*|\1\"${VM_MEMORY}mb\"|" fly.toml > "$CFG"
if ! grep -q "^app = \"$APP\"\$" "$CFG" || ! grep -q "^primary_region = \"$REGION\"\$" "$CFG"; then
    die "fly.toml must keep its top-level 'app = ...' and 'primary_region = ...' lines."
fi
grep -q "^[[:space:]]*memory = \"${VM_MEMORY}mb\"\$" "$CFG" || die "fly.toml must keep the 'memory = ...' line of its [[vm]] section."

args=(deploy --config "$CFG" --app "$APP" --remote-only --ha=false)
# --env and the edited config only last for one deploy, so both always match each other.
if [ -n "${PANEL_PORT:-}" ]; then
    sed -i.bak "s|^\([[:space:]]*internal_port = \)7777$|\1$PANEL_PORT|" "$CFG" && rm -f "$CFG.bak"
    args+=(--env "PANEL_PORT=$PANEL_PORT")
fi
if [ "$PUBLIC" = yes ]; then
    cat >>"$CFG" <<TOML

[[services]]
  protocol = "tcp"
  internal_port = $NODE_PORT
  auto_stop_machines = "off"
  auto_start_machines = false
  min_machines_running = 1

  [[services.ports]]
    port = $NODE_PORT
TOML
    args+=(--env REBECCA_NODE_PUBLIC=true)
fi
if [ "$PUBLIC" = yes ] || [ "$SG" = yes ]; then
    ips=$("$FLY" ips list --app "$APP" --json)
    if ! python3 -c 'import json,sys
sys.exit(0 if any(str({k.lower(): v for k, v in i.items()}.get("type", "")).lower() == "v4" for i in json.loads(sys.argv[1]) or []) else 1)' "$ips"; then
        say "Allocating a dedicated IPv4 (billed monthly) ..."
        "$FLY" ips allocate-v4 --app "$APP" --yes
    fi
fi
# A list of the CDN ports that get published, and why the others do not.
CDN_OPEN="" CDN_SKIPPED=""
service() {  # <protocol> <public port> <internal port> [handlers]
    printf '\n[[services]]\n  protocol = "%s"\n  internal_port = %s\n  auto_stop_machines = "off"\n  auto_start_machines = false\n  min_machines_running = 1\n\n  [[services.ports]]\n    port = %s\n' "$1" "$3" "$2"
    [ -z "${4:-}" ] || printf '    handlers = %s\n' "$4"
}
if [ "$SG" = yes ] || [ "$CDN" = yes ]; then
    # NaiveProxy and the CDN ports need the raw ports 443 and 80, so the panel's public address
    # moves: to its own port with CDN ports on (8443 is one of them), else to 8443.
    panel_port=${PANEL_PORT:-7777}
    PANEL_PUBLIC=8443
    [ "$CDN" != yes ] || PANEL_PUBLIC=$panel_port
    awk '/^\[http_service\]/ {skip=1; next} skip && /^\[/ {skip=0} !skip' "$CFG" > "$CFG.tmp" && mv "$CFG.tmp" "$CFG"
    service tcp "$PANEL_PUBLIC" "$panel_port" '["tls", "http"]' >>"$CFG"
fi
if [ "$SG" = yes ]; then
    { service udp 53 53; service tcp 443 8444; service tcp 80 8081; } >>"$CFG"
fi
if [ "$CDN" = yes ]; then
    for p in $CDN_LIST; do
        if [ "$p" = "$panel_port" ]; then
            CDN_SKIPPED="$CDN_SKIPPED $p(BackPack-panel)"
        elif [ "$SG" = yes ] && { [ "$p" = 80 ] || [ "$p" = 443 ]; }; then
            CDN_SKIPPED="$CDN_SKIPPED $p(SlipGate)"
        elif [ "$p" = 2053 ] && [ "$panel" != rebecca ]; then
            # the 3x-ui panel listens here, with admin/admin until you change it: never publish it
            CDN_SKIPPED="$CDN_SKIPPED $p(3x-ui-panel)"
        elif [ "$p" = "$NODE_PORT" ]; then
            CDN_SKIPPED="$CDN_SKIPPED $p(Rebecca-node)"
        else
            # no handlers: the bytes reach Xray as they are, and Xray does TLS itself
            service tcp "$p" "$p" >>"$CFG"
            CDN_OPEN="$CDN_OPEN $p"
        fi
    done
    # Cloudflare reaches the ports on the app's IPv6 (free); the panel also needs an IPv4.
    ips=$("$FLY" ips list --app "$APP" --json)
    has_ip() {  # <type>...
        python3 -I -c 'import json,sys
have={str({k.lower(): v for k, v in i.items()}.get("type", "")).lower() for i in json.loads(sys.argv[1]) or []}
sys.exit(0 if have & set(sys.argv[2:]) else 1)' "$ips" "$@"
    }
    has_ip v6 || "$FLY" ips allocate-v6 --app "$APP"
    has_ip v4 shared_v4 || "$FLY" ips allocate-v4 --shared --app "$APP"
fi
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

# Which panel the public address shows depends on internal_port in fly.toml (7777 or 2053).
PORT=$(sed -n 's/^[[:space:]]*internal_port[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' fly.toml | head -n 1)
# XRAY_PANEL not given: a value set by an earlier deploy is still on the app. Only the names of
# secrets can be read back, not their values.
names=$("$FLY" secrets list --app "$APP" 2>/dev/null || true)
if [ -z "$panel" ]; then
    if grep -qw XRAY_PANEL <<<"$names"; then panel=earlier; else panel=sanaei; fi
fi
case "$panel" in
    sanaei)  XNAME="3x-ui panel  "; XLOGIN="(first login: admin / admin - change it at once)" ;;
    *)       XNAME="Xray panel   "; XLOGIN="(the mode chosen earlier with XRAY_PANEL; a Rebecca node has no panel here)" ;;
esac
say ""
say "Done."
[ "$SG" = no ] || [ "$CDN" = yes ] || say "  (SlipGate is on: the BackPack panel is on port 8443, see the SlipGate lines below.)"
if [ "$CDN" = yes ]; then
    say "  BackPack panel : https://$APP.fly.dev:$PANEL_PUBLIC/<path>/"
    say "  CDN ports      :$CDN_OPEN"
    [ -z "$CDN_SKIPPED" ] || say "  Not published  :$CDN_SKIPPED"
    say "  Cloudflare     : add a proxied AAAA record with this app's IPv6 (fly ips list -a $APP)."
    [ "$panel" = rebecca ] || say "  3x-ui panel    : not public. Run  fly proxy 2053:2053 -a $APP  and open http://localhost:2053/"
elif [ "$panel" = rebecca ]; then
    if [ "$PORT" = 7777 ]; then
        say "  BackPack panel : https://$APP.fly.dev/<path>/"
    else
        say "  BackPack panel : not public. Run  fly proxy 7777:7777 -a $APP  and open http://localhost:7777/<path>/"
        say "                   (nothing answers on public port $PORT in this mode; internal_port = 7777 in fly.toml publishes this panel)"
    fi
    say "  Rebecca node   : no panel here. On the Iran server forward e.g. 127.0.0.1:62060=127.0.0.1:62050 in the tunnel,"
    say "                   then add the node in your Rebecca panel with address 127.0.0.1 and control port 62060."
    if [ -z "${REBECCA_NODE_BUNDLE:-}" ] && ! grep -qw REBECCA_NODE_BUNDLE <<<"$names"; then
        say "  NOTE: REBECCA_NODE_BUNDLE is not set on the app. Unless the volume already holds a bundle, the node does not start."
    fi
elif [ "$PORT" = 2053 ]; then
    say "  $XNAME  : https://$APP.fly.dev/"
    say "                   $XLOGIN"
    say "  BackPack panel : not public. Run  fly proxy 7777:7777 -a $APP  and open http://localhost:7777/<path>/"
else
    say "  BackPack panel : https://$APP.fly.dev/<path>/"
    say "  $XNAME  : not public. Run  fly proxy 2053:2053 -a $APP  and open http://localhost:2053/"
    say "                   $XLOGIN"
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
    [ "$CDN" = yes ] || say "  SlipGate on, so the BackPack panel is at https://$APP.fly.dev:8443/<path>/ (not on 443)."
    say "  SlipGate DNS records:   A ns.$dom -> $ip   |   A ${SLIPGATE_NAIVE_DOMAIN:-$dom} -> $ip"
    say "                          NS t ts s ss v vs r rs .$dom -> ns.$dom"
    say "  SlipGate client configs: fly logs -a $APP  (lines after '[slipgate] Client configs'),"
    say "                          or all at once: fly ssh console -a $APP -C slipgate-links"
fi
say "  Panel path     : in the logs, the line '[panel] web panel on port ... under /<path>/'"
say "  Logs           : fly logs -a $APP"
