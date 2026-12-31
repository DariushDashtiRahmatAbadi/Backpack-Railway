#!/bin/bash
# Prepares the chroot SlipGate runs in and the firewall that keeps its users away from the other
# programs of this container, then starts slipgate/entrypoint.sh inside it.
set -euo pipefail
ROOT=/opt/slipgate
die() { echo "[slipgate] ERROR: $*" >&2; sleep 60; exit 1; }
[ -x "$ROOT/usr/local/bin/slipgate" ] || die "SlipGate is only built for amd64."

# Keys and the generated password live on the same volume as the panel.
mkdir -p /etc/x-ui/slipgate "$ROOT/data" "$ROOT/proc" "$ROOT/dev"
mountpoint -q "$ROOT/data" || mount -o bind /etc/x-ui/slipgate "$ROOT/data" || die "cannot mount the data folder (SlipGate runs on Fly.io only)."
mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc" || die "cannot mount /proc."
mountpoint -q "$ROOT/dev" || mount -o rbind /dev "$ROOT/dev" || die "cannot mount /dev."
cp /etc/hosts /etc/resolv.conf "$ROOT/etc/"

# SlipGate's SSH, SOCKS, SOAR, NaiveProxy and MasterDnsVPN users must not reach the panels on this
# machine, nor the private networks around it (on Fly.io: the other apps of your organization).
# None of those processes is root; they may open one local connection only: the tunnel SSH server.
# DNS (port 53) stays. Written with nft's own "meta skuid": Fly.io's kernel lacks the module behind
# `iptables -m owner`.
firewall() {  # <ip|ip6> <private ranges> <verdict for tcp> [rule for the tunnel SSH server]
    nft -f - <<NFT
table $1 slipgate
delete table $1 slipgate
table $1 slipgate {
    chain output {
        type filter hook output priority 0; policy accept;
        meta skuid != 0 $1 daddr { $2 } udp dport != 53 drop
        meta skuid != 0 $1 daddr { $2 } tcp dport != 53 tcp flags & (fin | syn | rst | ack) == syn drop
        oifname != "lo" accept
        meta l4proto != tcp accept
        tcp flags & (fin | syn | rst | ack) != syn accept
        ${4:-}
        meta skuid != 0 $3
    }
}
NFT
}
v4="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16"
v6="fc00::/7, fe80::/10"
ssh_rule="ip daddr 127.0.0.2 tcp dport 22 accept"
# "reject" answers at once; "drop" is there for a kernel without the reject module.
firewall ip "$v4" "reject with tcp reset" "$ssh_rule" || firewall ip "$v4" drop "$ssh_rule" \
    || die "the IPv4 firewall could not be set up, so SlipGate is not started."
firewall ip6 "$v6" "reject with tcp reset" || firewall ip6 "$v6" drop \
    || die "the IPv6 firewall could not be set up, so SlipGate is not started."
echo "[slipgate] firewall ready: tunnel users cannot reach this machine or private networks."

# Only these variables reach the chroot (MASTERDNS_CONFIG may have spaces and several lines).
pass=()
for name in ${!SLIPGATE_@} ${!MASTERDNS@}; do pass+=("$name=${!name}"); done
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "${pass[@]}" SLIPGATE=true chroot "$ROOT" /entrypoint.sh
