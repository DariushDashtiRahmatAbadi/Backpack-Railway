# Optional parts are built only when their variable is set, so the build is faster and the image smaller.
#   WITH_EZTUNNEL, WITH_CTUNNEL, WITH_DNS, WITH_SLIPGATE, WITH_GOOSE, WITH_REBECCA = yes or no
# Empty: decided from the variable the part belongs to, when the platform passes variables to the build
# (Railway does; Fly.io does not: there use deploy/fly-deploy.sh, or [build.args] in fly.toml).
# The values are only tested for being set, here; none of them is written into the image.
ARG WITH_EZTUNNEL
ARG WITH_CTUNNEL
ARG WITH_DNS
ARG WITH_SLIPGATE
ARG WITH_GOOSE
ARG WITH_REBECCA
ARG BPRW_LINK
ARG EZTUNNEL_CODE
ARG CTUNNEL_LINK
ARG CTUNNEL_TEST_LINK
ARG SLIPGATE_DOMAIN
ARG GOOSE
ARG SET_EZTUNNEL=${EZTUNNEL_CODE}${BPRW_LINK}
ARG SET_CTUNNEL=${CTUNNEL_LINK}${CTUNNEL_TEST_LINK}${BPRW_LINK}
ARG AUTO_EZTUNNEL=${SET_EZTUNNEL:+yes}
ARG AUTO_CTUNNEL=${SET_CTUNNEL:+yes}
ARG AUTO_DNS=${BPRW_LINK:+yes}
ARG AUTO_SLIPGATE=${SLIPGATE_DOMAIN:+yes}
ARG AUTO_GOOSE=${GOOSE:+yes}
ARG BUILD_EZTUNNEL=${WITH_EZTUNNEL:-${AUTO_EZTUNNEL:-no}}
ARG BUILD_CTUNNEL=${WITH_CTUNNEL:-${AUTO_CTUNNEL:-no}}
ARG BUILD_DNS=${WITH_DNS:-${AUTO_DNS:-no}}
ARG BUILD_SLIPGATE=${WITH_SLIPGATE:-${AUTO_SLIPGATE:-no}}
ARG BUILD_GOOSE=${WITH_GOOSE:-${AUTO_GOOSE:-no}}

# Stage 1 - a glibc runtime, nothing else. BackPack's NaiveProxy and sing-box helpers are built for glibc,
# and the image below is Alpine (musl): without these files they fail with "No such file or directory"
# (the missing loader), and the Connection Test shows their rows as Skipped. Only six small files are
# taken (about 3.6 MB); they go to the places glibc looks in, which musl never uses.
FROM debian:bookworm-slim AS glibc
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) M=x86_64-linux-gnu;  LD_DIR=/lib64; LD=ld-linux-x86-64.so.2 ;; \
      arm64) M=aarch64-linux-gnu; LD_DIR=/lib;   LD=ld-linux-aarch64.so.1 ;; \
      *) echo "unsupported architecture: $(dpkg --print-architecture)"; exit 1 ;; \
    esac; \
    mkdir -p "/out/usr/lib/$M" "/out$LD_DIR"; \
    for f in "$LD" libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 libgcc_s.so.1; do \
      cp -L "/lib/$M/$f" "/out/usr/lib/$M/$f"; \
    done; \
    cp -L "/lib/$M/$LD" "/out$LD_DIR/$LD"

# MasterDnsVPN (MIT), part of the SlipGate tunnels: only its server, built from the pinned release.
# https://github.com/masterking32/MasterDnsVPN The commit is checked, go.sum checks the modules.
FROM golang:1.25-alpine AS masterdns
ARG MASTERDNS_VERSION=v2026.11.18.210322-7198b45
ARG MASTERDNS_COMMIT=7198b45b86c7def2e226e41bcca3eca8ca2ea502
RUN set -eux; \
    apk add --no-cache git; \
    git clone --depth 1 --branch "$MASTERDNS_VERSION" https://github.com/masterking32/MasterDnsVPN /src; \
    cd /src; \
    [ "$(git rev-parse HEAD)" = "$MASTERDNS_COMMIT" ]; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /masterdnsvpn-server ./cmd/server; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /masterdnsvpn-client ./cmd/client

# The clients of the DNS tunnels. They do not run here: bprw copies them to the Iran server over its
# link (cli/bprw.py), so that server downloads nothing from GitHub for them.
# Soar ships its client only as a library (https://github.com/getlantern/soar, the version SlipGate
# uses); cli/soar-client is a small SOCKS5 proxy around it.
FROM golang:1.25-alpine AS soarclient-yes
ARG SOAR_VERSION=v0.2.4
ARG SOAR_COMMIT=fea80aae6c60a9f27d7358e5f967cbc9b57bb37d
RUN set -eux; \
    apk add --no-cache git; \
    git clone --depth 1 --branch "$SOAR_VERSION" https://github.com/getlantern/soar /src; \
    [ "$(git -C /src rev-parse HEAD)" = "$SOAR_COMMIT" ]
COPY cli/soar-client/main.go /src/cmd/soar-client/main.go
RUN cd /src && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/soar-client ./cmd/soar-client

# https://github.com/Mygod/slipstream-rust (Apache-2.0), tested against SlipGate's slipstream-server.
# Built on Debian: the Iran server needs glibc and OpenSSL 3 (Ubuntu 22.04 or newer).
FROM rust:1-bookworm AS slipstream-yes
ARG SLIPSTREAM_COMMIT=7de506b222c83ae97a19a618e33fe26899af1bd5
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends cmake pkg-config libssl-dev; \
    git init -q /src; cd /src; \
    git fetch -q --depth 1 https://github.com/Mygod/slipstream-rust "$SLIPSTREAM_COMMIT"; \
    git checkout -q FETCH_HEAD; \
    git submodule update --init --depth 1; \
    cargo build --release --locked -p slipstream-client; \
    mkdir /out; cp target/release/slipstream-client /out/; \
    strip /out/slipstream-client

# NoizDNS (https://github.com/anonvector/noizdns) also ships its client only as a library; its dnstt
# fork (https://github.com/anonvector/dnstt) sits next to it. Both at the commits SlipNet uses.
FROM golang:1.26-alpine AS noizclient-yes
ARG NOIZDNS_COMMIT=17ac5cf4e45cd09fa6f4bde09362e334dc4b8b55
ARG DNSTT_COMMIT=51bdba3948d44b3175bc88ea40b2116bb9daff07
RUN set -eux; \
    apk add --no-cache git; \
    fetch() { git init -q "/src/$1"; git -C "/src/$1" fetch -q --depth 1 "https://github.com/anonvector/$1" "$2"; \
              git -C "/src/$1" checkout -q FETCH_HEAD; }; \
    fetch noizdns "$NOIZDNS_COMMIT"; fetch dnstt "$DNSTT_COMMIT"
COPY cli/noizdns-client/main.go /src/noizdns/cmd/noizdns-client/main.go
RUN cd /src/noizdns && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/noizdns-client ./cmd/noizdns-client

FROM alpine:3 AS noizclient-no
RUN mkdir /out
FROM noizclient-${BUILD_DNS} AS noizclient

FROM alpine:3 AS soarclient-no
RUN mkdir /out
FROM alpine:3 AS slipstream-no
RUN mkdir /out
FROM soarclient-${BUILD_DNS} AS soarclient
FROM slipstream-${BUILD_DNS} AS slipstream

# MasterDnsVPN's client, for the Iran server (the masterdns stage is not built without it).
FROM alpine:3 AS mdclient-yes
COPY --from=masterdns /masterdnsvpn-client /out/
FROM alpine:3 AS mdclient-no
RUN mkdir /out
FROM mdclient-${BUILD_DNS} AS mdclient

# SlipGate (optional, Fly.io only: its DNS tunnels need UDP 53). https://github.com/anonvector/slipgate
# (AGPL-3.0). Its programs need a Debian userland (slipstream-server: glibc and OpenSSL 3), so it is
# built as one here and runs chrooted in /opt/slipgate, in the same container and app as BackPack.
FROM debian:bookworm-slim AS slipgate-yes

ARG SLIPGATE_VERSION=v1.6.8

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl openssh-server libssl3 \
    && useradd -r -M -U -s /usr/sbin/nologin sgrun \
    && mkdir -p /data \
    && if [ "$(dpkg --print-architecture)" = amd64 ]; then \
       B="https://github.com/anonvector/slipgate/releases/download/${SLIPGATE_VERSION}" \
    && cd /usr/local/bin \
    && for f in slipgate dnstt-server vaydns-server slipstream-server caddy-naive; do \
           curl -fsSL -o "$f" "$B/$f-linux-amd64" || exit 1; \
       done \
    && printf '%s  %s\n' \
           fa92109a566b62d31e1af17984281abc6b30e16af42d06fef472e9badf936fc5 slipgate \
           c5e627b03e1e79329450833adcd52cf907d8102fd9d2498a2ffbdee1d69ff02f dnstt-server \
           9a6efbd0764ea1f9da199b1b16eb6f536c2a53700d4d5255bd8ea20203737b7e vaydns-server \
           d0254a986e7841cc1555fec459db6df562dd24c1186af6656c20a4a90d9e11ef slipstream-server \
           88099ffd284666727b1d3e8224320e9190e1171932f9c3a5e871dc2f67380fef caddy-naive \
           | sha256sum -c - \
    && chmod 0755 slipgate dnstt-server vaydns-server slipstream-server caddy-naive; \
    fi \
    # Only what runs is kept: no download tool, package lists, manuals or translations
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/apt /etc/ssh/ssh_host_* \
              /usr/share/doc/* /usr/share/man/* /usr/share/info/* /usr/share/locale/*

COPY --from=masterdns /masterdnsvpn-server /usr/local/bin/masterdnsvpn-server
COPY --from=masterdns /src/server_config.toml.simple /usr/local/share/slipgate/masterdns-server.toml
COPY --from=masterdns /src/client_config.toml.simple /usr/local/share/slipgate/masterdns-client.toml
COPY slipgate/masterdns.sh /usr/local/share/slipgate/masterdns.sh
COPY slipgate/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

# What goes to /opt/slipgate: all of the stage above, or nothing (it is then not built).
FROM alpine:3 AS slipgate-root-yes
COPY --from=slipgate-yes / /out/
FROM alpine:3 AS slipgate-root-no
RUN mkdir /out
FROM slipgate-root-${BUILD_SLIPGATE} AS slipgate

# GooseRelayVPN (optional, GOOSE=yes): only its server, built from the pinned release.
# https://github.com/kianmhz/GooseRelayVPN (MIT). The commit is checked, go.sum checks the modules.
FROM golang:1.22-alpine AS goose-yes

ARG GOOSE_VERSION=v1.7.1
ARG GOOSE_COMMIT=ec72d79c056f9b866ead5bfa2fdaa32381956bdb

RUN set -eux; \
    apk add --no-cache git; \
    git clone --depth 1 --branch "$GOOSE_VERSION" https://github.com/kianmhz/GooseRelayVPN /src; \
    cd /src; \
    [ "$(git rev-parse HEAD)" = "$GOOSE_COMMIT" ]; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$GOOSE_VERSION" -o /out/usr/local/bin/goose-server ./cmd/server; \
    mkdir -p /out/usr/local/share/backpack-railway; \
    cp apps_script/Code.gs /out/usr/local/share/backpack-railway/goose-Code.gs

FROM alpine:3 AS goose-no
RUN mkdir /out
FROM goose-${BUILD_GOOSE} AS goose

# C-Tunnel (optional, CTUNNEL_LINK): its manager and engine, built from the pinned release.
# https://github.com/CIAUB/C-Tunnel (AGPL-3.0). The commit is checked, go.sum checks the modules.
FROM golang:1.26-alpine AS ctunnel-yes

ARG CTUNNEL_VERSION=v2.2.1
ARG CTUNNEL_COMMIT=b7b51733196f0b24d09fa5c5ba55b206dee26439

RUN set -eux; \
    apk add --no-cache git; \
    git clone --depth 1 --branch "$CTUNNEL_VERSION" https://github.com/CIAUB/C-Tunnel /src; \
    cd /src; \
    [ "$(git rev-parse HEAD)" = "$CTUNNEL_COMMIT" ]; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/ ./cmd/ctunnel ./cmd/ctunnel-engine

FROM alpine:3 AS ctunnel-no
RUN mkdir /out

FROM ctunnel-${BUILD_CTUNNEL} AS ctunnel

# EZTunnel (optional, EZTUNNEL_CODE): built from the pinned release, with ez-config (ours), which does
# what its interactive manager does with a pairing code. https://github.com/B3hnamR/EZTunnel (AGPL-3.0).
# The commit is checked, Cargo.lock pins the crates. BoringSSL (its Chrome-like TLS) needs cmake and C++,
# and bindgen needs a dynamically linked build.
FROM rust:1-alpine AS eztunnel-yes

ARG EZTUNNEL_VERSION=v0.18.0
ARG EZTUNNEL_COMMIT=e35c92a5c3fb01bb247e792497060a034a03b093

RUN apk add --no-cache git musl-dev make cmake g++ perl linux-headers clang-dev
RUN set -eux; \
    git clone --depth 1 --branch "$EZTUNNEL_VERSION" https://github.com/B3hnamR/EZTunnel /src; \
    [ "$(git -C /src rev-parse HEAD)" = "$EZTUNNEL_COMMIT" ]
COPY eztunnel/ez-config.rs /src/src/bin/ez-config.rs
RUN set -eux; \
    cd /src; \
    RUSTFLAGS="-C target-feature=-crt-static" cargo build --release --locked --bin eztunnel --bin ez-config; \
    mkdir /out; cp target/release/eztunnel target/release/ez-config /out/

FROM alpine:3 AS eztunnel-no
RUN mkdir /out
FROM eztunnel-${BUILD_EZTUNNEL} AS eztunnel

# The image that runs.
FROM ghcr.io/mhsanaei/3x-ui:latest

# The base image brings the Sanaei panel (3x-ui). The Rebecca node is added below, and the
# variable XRAY_PANEL picks at start which of the two runs.

# Only what runs here: supervisor runs every process, gawk is what the log colouring in
# fake_journalctl.sh is written for. bash and curl are already in the base image. xz unpacks
# NaiveProxy's release archive (helpers.sh).
# Everything else this image used to install (git, jq, wget, sqlite, libc6-compat) is gone:
# BackPack is now a static release binary, not a cloned repository.
# iproute2 (ip, tc, ss) and iputils-ping replace Alpine's busybox applets, which BackPack's
# Connection Test needs the real ones of: the GRE row runs `ip link add ... type gre key N`, the
# L3 rows (xDi, SNI) run `tc qdisc replace` and set the queue length, and the path checks use
# `ss` and `ping -M do`. They only matter where the host grants CAP_NET_ADMIN and /dev/net/tun.
RUN apk add --no-cache supervisor bash curl gawk xz iproute2 iproute2-tc iproute2-ss iputils-ping nftables libstdc++ libgcc \
    && mkdir -p /etc/supervisor/conf.d /etc/supervisor/custom.d /etc/supervisor/panel.d /etc/systemd/system /etc/backpack /var/log \
    # BackPack calls sudo; there is nobody to elevate to in a container
    && printf '#!/bin/bash\nexec "$@"\n' > /usr/bin/sudo && chmod +x /usr/bin/sudo \
    # Unit files for the web panel and the monitor. They run as programs of supervisord.conf;
    # these files exist because BackPack treats a missing unit as "service not installed".
    && for s in webui monitor; do \
         printf '[Service]\nExecStart=/usr/local/bin/backpack --%s\nRestart=always\n' "$s" \
           > "/etc/systemd/system/backpack-$s.service"; \
       done

# BackPack: official static release binary, verified against the published SHA256SUMS.
# It must live at /usr/local/bin/backpack, because the tunnel unit it writes runs
# "/usr/local/bin/backpack -c /etc/backpack/<name>.toml".
# Always the latest release.
RUN set -eux; \
    case "$(uname -m)" in \
      x86_64|amd64)  ARCH=amd64 ;; \
      aarch64|arm64) ARCH=arm64 ;; \
      *) echo "unsupported architecture: $(uname -m)"; exit 1 ;; \
    esac; \
    BASE="https://github.com/AminMGMT/BackPack/releases/latest/download"; \
    ASSET="backpack_linux_${ARCH}.tar.gz"; \
    cd /tmp; \
    curl -fsSL -o "$ASSET" "$BASE/$ASSET"; \
    curl -fsSL -o SHA256SUMS "$BASE/SHA256SUMS"; \
    grep -E "[[:space:]]\*?${ASSET}\$" SHA256SUMS | sha256sum -c -; \
    tar -xzf "$ASSET" backpack; \
    install -m 0755 backpack /usr/local/bin/backpack; \
    rm -f "$ASSET" SHA256SUMS backpack

# BackPack's protocol helpers: NaiveProxy + sing-box (Native / HTTP2) and Xray (XHTTP, REALITY / Vision).
# Without them the Connection Test shows those rows as Skipped. BackPack's own installer installs them
# when asked to; this image never runs that installer (the binary above is put
# in place directly, and the installer refuses NaiveProxy on musl), so helpers.sh does the same step:
# the same pinned releases, SHA256 checks and directories,
#     /usr/local/lib/backpack/helpers/<tool>/<version>-<arch>/<tool>
# which is the only place BackPack looks. A missing or broken helper fails the build.
COPY --from=glibc /out/ /
COPY backpack/helpers.sh /usr/local/bin/helpers.sh
RUN set -eux; \
    chmod 0755 /usr/local/bin/helpers.sh; \
    /usr/local/bin/helpers.sh install; \
    /usr/local/bin/helpers.sh verify

# Rebecca node (XRAY_PANEL=rebecca): rebecca-node, which a Rebecca panel on another server
# manages, and the Xray it runs.
# The node: always the latest release, checked against the .sha256 file published next to it
# (REBECCA_NODE_VERSION=v1.10.2, say, builds that one instead).
# Xray: pinned, and rebecca.sha256 holds its checksums: to move to another version, change it here
# and put the new checksums in that file.
# Built only for XRAY_PANEL=rebecca (or WITH_REBECCA=yes).
ARG WITH_REBECCA
ARG XRAY_PANEL
ARG REBECCA_NODE_VERSION=latest
ARG REBECCA_XRAY_VERSION=v26.11.9
COPY rebecca/rebecca.sha256 /tmp/rebecca/rebecca.sha256
# The release feed changes when a new node is published, so a build cache never keeps an old one.
ADD https://github.com/rebeccapanel/rebecca-node/releases.atom /tmp/rebecca/releases.atom
RUN set -eux; \
    want="${WITH_REBECCA:-}"; \
    if [ -z "$want" ]; then \
      case "$(printf '%s' "${XRAY_PANEL:-}" | tr -d "[:space:]\"'" | tr '[:upper:]' '[:lower:]')" in rebecca*) want=yes ;; esac; \
    fi; \
    if [ "$want" != yes ]; then echo "rebecca-node is not built (XRAY_PANEL is not rebecca)"; rm -rf /tmp/rebecca; exit 0; fi; \
    case "$(uname -m)" in \
      x86_64|amd64)  ARCH=amd64; XRAY_ASSET=Xray-linux-64.zip ;; \
      aarch64|arm64) ARCH=arm64; XRAY_ASSET=Xray-linux-arm64-v8a.zip ;; \
      *) echo "unsupported architecture: $(uname -m)"; exit 1 ;; \
    esac; \
    REPO=https://github.com/rebeccapanel/rebecca-node; \
    VERSION="$REBECCA_NODE_VERSION"; \
    cd /tmp/rebecca; \
    candidates="$VERSION"; \
    # "latest": a release can be published before its files are uploaded, so older ones stand by
    if [ "$VERSION" = latest ]; then \
      url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$REPO/releases/latest"); \
      newest=${url##*/}; \
      candidates="$newest $(grep -oE 'releases/tag/v[0-9]+\.[0-9]+\.[0-9]+"' releases.atom | sed 's|.*/||; s|"$||' | grep -vxF "$newest" | sort -rV | head -n 3 | tr '\n' ' ')"; \
    fi; \
    found=; \
    for VERSION in $candidates; do \
      case "$VERSION" in v[0-9]*) ;; *) continue ;; esac; \
      NODE_ASSET="rebecca-node-${VERSION}-linux-${ARCH}"; \
      if curl -fsSL -o "$NODE_ASSET" "$REPO/releases/download/${VERSION}/${NODE_ASSET}" \
         && curl -fsSL -o node.sha256 "$REPO/releases/download/${VERSION}/${NODE_ASSET}.sha256"; then found=1; break; fi; \
      echo "rebecca-node ${VERSION}: files not available, trying an older release"; \
    done; \
    [ -n "$found" ] || { echo "no rebecca-node release could be downloaded (tried: $candidates)"; exit 1; }; \
    echo "$(awk '{print $1; exit}' node.sha256)  ${NODE_ASSET}" | sha256sum -c -; \
    curl -fsSL -o "$XRAY_ASSET" "https://github.com/XTLS/Xray-core/releases/download/${REBECCA_XRAY_VERSION}/${XRAY_ASSET}"; \
    line=$(grep -E "[[:space:]]${XRAY_ASSET}\$" rebecca.sha256) || { echo "rebecca.sha256 has no checksum for ${XRAY_ASSET}"; exit 1; }; \
    echo "$line" | sha256sum -c -; \
    mkdir -p /opt/rebecca/node /opt/rebecca/xray; \
    install -m 0755 "$NODE_ASSET" /opt/rebecca/node/rebecca-node; \
    echo "${VERSION#v}" > /opt/rebecca/node/VERSION; \
    unzip -q "$XRAY_ASSET" xray geoip.dat geosite.dat -d /opt/rebecca/xray; \
    chmod 0755 /opt/rebecca/xray/xray; \
    # The node's data goes into the volume that already keeps 3x-ui's database
    ln -s /etc/x-ui/rebecca-node /var/lib/rebecca-node; \
    # Fail the build, not the deploy, if something here cannot run on this image
    /opt/rebecca/xray/xray version; \
    python3 -c 'import json, re, ssl, subprocess'; \
    cd /; rm -rf /tmp/rebecca

COPY --from=slipgate /out/ /opt/slipgate/
COPY slipgate/start.sh /usr/local/bin/slipgate-start.sh
COPY --chmod=0755 slipgate/links.sh /usr/local/bin/slipgate-links
COPY --chmod=0755 slipgate/masterdns-info.sh /usr/local/bin/masterdns-info
COPY slipgate/panel-slipgate.conf /usr/local/share/backpack-railway/
COPY --from=goose /out/ /
COPY --chmod=0755 goose/start.sh /usr/local/bin/goose-start.sh
COPY --chmod=0755 goose/info.sh /usr/local/bin/goose-info
COPY goose/panel-goose.conf /usr/local/share/backpack-railway/
COPY --from=ctunnel /out/ /usr/local/bin/
COPY --chmod=0755 ctunnel/apply.sh /usr/local/bin/ctunnel-apply.sh
COPY --chmod=0755 ctunnel/test.sh /usr/local/bin/ctunnel-test.sh
COPY --from=eztunnel /out/ /usr/local/bin/
# The agent of the Iran-side CLI (BPRW_LINK)
COPY --chmod=0755 cli/bprw.py /usr/local/bin/bprw
COPY --chmod=0755 eztunnel/start.sh /usr/local/bin/eztunnel-start.sh
COPY --chmod=0755 --from=soarclient /out/ /usr/local/share/bprw/clients/
COPY --chmod=0755 --from=noizclient /out/ /usr/local/share/bprw/clients/
COPY --chmod=0755 --from=slipstream /out/ /usr/local/share/bprw/clients/
COPY --chmod=0755 --from=mdclient /out/ /usr/local/share/bprw/clients/
# vaydns-client (also speaks DNSTT): the official release binary (amd64, like SlipGate itself)
ARG BUILD_DNS
RUN set -eux; \
    if [ "$BUILD_DNS" = yes ] && [ "$(uname -m)" = x86_64 ]; then \
      mkdir -p /usr/local/share/bprw/clients; cd /usr/local/share/bprw/clients; \
      curl -fsSL -o vaydns-client https://github.com/net2share/vaydns/releases/download/v0.4.0/vaydns-client-linux-amd64; \
      echo "f34f06e2fc0c4b82cfcc4eba2fefb5522ce021eb6fc55c9e04dbe7b58fae67ad  vaydns-client" | sha256sum -c -; \
      chmod 0755 vaydns-client; \
    fi
# The NaiveProxy client is the binary BackPack's helpers already installed above.
RUN set -eux; \
    if [ "$BUILD_DNS" = yes ]; then \
      mkdir -p /usr/local/share/bprw/clients; \
      cp /usr/local/lib/backpack/helpers/naive/*/naive /usr/local/share/bprw/clients/naive-client; \
    fi
# fail the build, not the deploy, if the binaries cannot run on this image
ARG BUILD_EZTUNNEL
RUN if [ "$BUILD_EZTUNNEL" = yes ]; then eztunnel --version; fi
COPY system/fake_systemctl.sh /usr/bin/systemctl
COPY system/fake_journalctl.sh /usr/bin/journalctl
COPY backpack/apply-link.sh /usr/local/bin/apply-link.sh
COPY backpack/conn-test.sh /usr/local/bin/conn-test.sh
COPY backpack/panel-config.sh /usr/local/bin/panel-config.sh
COPY rebecca/rebecca-node.py /usr/local/bin/rebecca-node.py
# The command the Rebecca panel's "Restart service" / "Update service" buttons make the node run
# (the node looks for `rebecca-node` in PATH and /usr/local/bin). The node itself is in /opt/rebecca/node.
COPY rebecca/rebecca-node-cli.sh /usr/local/bin/rebecca-node
COPY sanaei/panel-sanaei.conf rebecca/panel-rebecca.conf /usr/local/share/backpack-railway/
COPY system/supervisord.conf /etc/supervisor/conf.d/supervisord.conf
COPY system/entrypoint.sh /entrypoint.sh

# fake_systemctl.sh calls a bare `supervisorctl`, which only finds its socket through a
# config in one of its default locations - point /etc/supervisord.conf at ours.
RUN chmod +x /usr/bin/systemctl /usr/bin/journalctl /usr/local/bin/apply-link.sh /usr/local/bin/conn-test.sh \
             /usr/local/bin/panel-config.sh /usr/local/bin/rebecca-node.py /usr/local/bin/rebecca-node /usr/local/bin/slipgate-start.sh /entrypoint.sh \
    && ln -sf /etc/supervisor/conf.d/supervisord.conf /etc/supervisord.conf

# Ports for the platform: 2053 = 3x-ui panel (not used by the Rebecca node), 7777 = BackPack web panel
EXPOSE 2053 7777

ENTRYPOINT ["/entrypoint.sh"]