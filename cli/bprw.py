#!/usr/bin/env python3
"""bprw: build and test Backpack-Railway tunnels from the Iran server.

Iran server:     bprw install | link --host IP | test [--only ...] | apply CORE/METHOD --ports ... | serve
Foreign server:  bprw agent          (the link comes from the BPRW_LINK variable)

The foreign side dials the Iran server over TLS (certificate pinned in the link) and only does
what the Iran server asks: start or stop one of the known cores with a given configuration.
"""
try:
    import termios, tty
except ImportError:
    termios = None
import select as select_io
import argparse, base64, glob, hashlib, hmac, http.server, ipaddress, json, os, platform, queue, re, secrets, shlex, shutil, signal, socket
import ssl, statistics, subprocess, sys, tarfile, tempfile, threading, time, urllib.parse, urllib.request, zipfile

ROOT = os.geteuid() == 0
BIN_DIR = os.environ.get("BPRW_BIN", "")
VERSION = "0.1.0"        # of bprw itself; releases are tagged v<VERSION>
EZ_VERSION = "v0.18.0"   # the same release the image builds
CT_VERSION = "v2.2.1"    # the same C-Tunnel release the image builds
MB = 1024 * 1024

CORES = {
    "backpack": ["tcp", "tcpmux", "stripe", "stealth", "pck", "ws", "wss", "wsmux", "wssmux", "kcp", "quic", "udp",
                 "xdi", "sudoku", "ledger", "tide", "chameleon", "naive", "xhttp", "vision"],
    "eztunnel": ["tcp", "tcp-plain", "kcp", "ws", "http"],
    "ctunnel": ["tcp", "tcpmux", "pck", "ws", "wsmux", "wss", "wssmux", "udp", "udpmux", "faketcp",
                "quic-datagram", "atlas", "helios", "game-kcp"],
    # DNS tunnels: the servers run on the foreign server (SlipGate and MasterDnsVPN), the clients here
    "dns": ["dnstt-socks", "dnstt-ssh", "noizdns-socks", "noizdns-ssh", "vaydns-socks", "vaydns-ssh",
            "slipstream-socks", "slipstream-ssh", "soar-direct", "soar-ssh", "naive-socks", "naive-ssh", "masterdns"],
}
ALL = [f"{c}/{m}" for c, ms in CORES.items() for m in ms]


def say(msg=""):
    print(msg, flush=True)


def die(msg):
    sys.exit("error: " + msg)


def data_dir():
    d = os.environ.get("BPRW_DATA") or ("/etc/bprw" if ROOT else os.path.expanduser("~/.bprw"))
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def save(name, obj):
    path = os.path.join(data_dir(), name)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def load(name):
    try:
        with open(os.path.join(data_dir(), name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def has_binary(core):
    core = "ctunnel-engine" if core == "ctunnel" else core
    for p in (os.path.join(BIN_DIR, core) if BIN_DIR else "", os.path.join(data_dir(), "bin", core), shutil.which(core)):
        if p and os.access(p, os.X_OK):
            return p
    return None


def binary(core):
    return has_binary(core) or die(f"{core} is not installed here: run 'bprw install' (on the foreign server: "
                                  "deploy it again with this server's new link)")


# --- cores -------------------------------------------------------------------------------------
def toml(section, values):
    return f"[{section}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in values.items())


# Methods that are BackPack's tcpmux with one more line on both sides.
MUX_EXTRA = {"stripe": 'speed = "stripe"\n', **{m: f'encryption = "{m}"\n' for m in ("sudoku", "ledger", "tide", "chameleon")}}
HTTPS_METHODS = ("naive", "xhttp", "vision")   # BackPack's TCP engine inside a helper program
# The helpers, the same pinned releases as backpack/helpers.sh: version, then per CPU the file and its SHA-256.
HELPERS = {
    "sing-box": ("v1.14.2", "SagerNet/sing-box", {
        "amd64": ("sing-box-1.14.2-linux-amd64.tar.gz", "a684484d7477d1437282ee411f4d131d0340aaad60a7868841ebd5d87dd8a0c6"),
        "arm64": ("sing-box-1.14.2-linux-arm64.tar.gz", "b43a1fb1bda131c6653576741ce527eb2bdeab7c9308ca90ee8b972abb7e4a7f")}),
    "xray": ("v26.3.27", "XTLS/Xray-core", {
        "amd64": ("Xray-linux-64.zip", "23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae"),
        "arm64": ("Xray-linux-arm64-v8a.zip", "4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c")}),
}


def helper(name):
    """A helper of the HTTPS methods on the Iran server, downloaded the first time it is needed."""
    for folder in (BIN_DIR, os.path.join(data_dir(), "bin")):
        path = folder and os.path.join(folder, name)
        if path and os.access(path, os.X_OK):
            return path
    version, repo, files = HELPERS[name]
    asset, digest = files[{"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine()) or die("unsupported CPU")]
    say(f"downloading {asset}")
    folder = os.path.join(data_dir(), "bin")
    os.makedirs(folder, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, asset)
        urllib.request.urlretrieve(f"https://github.com/{repo}/releases/download/{version}/{asset}", archive)
        with open(archive, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != digest:
                die(f"{asset}: wrong checksum")
        if asset.endswith(".zip"):
            with zipfile.ZipFile(archive) as z, open(os.path.join(tmp, name), "wb") as out:
                out.write(z.read(name))
        else:
            with tarfile.open(archive) as t:
                for member in t.getmembers():
                    base = os.path.basename(member.name)
                    if base in (name, "libcronet.so") and member.isfile():
                        with open(os.path.join(tmp, base), "wb") as out:
                            shutil.copyfileobj(t.extractfile(member), out)
        for base in (name, "libcronet.so"):
            if os.path.exists(os.path.join(tmp, base)):
                shutil.move(os.path.join(tmp, base), os.path.join(folder, base))
    os.chmod(os.path.join(folder, name), 0o755)
    return os.path.join(folder, name)


def https_certificate(name):
    """A self-signed certificate for this name or address; the foreign side is given the public half."""
    folder = os.path.join(data_dir(), "certs")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    crt, key = os.path.join(folder, name + ".crt"), os.path.join(folder, name + ".key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        try:
            ipaddress.ip_address(name)
            alt = "IP:" + name
        except ValueError:
            alt = "DNS:" + name
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "825", "-subj", "/CN=" + name, "-addext", "subjectAltName=" + alt,
                        "-addext", "extendedKeyUsage=serverAuth", "-keyout", key, "-out", crt],
                       check=True, capture_output=True)
        os.chmod(key, 0o600)
    return crt, key


def vision_cover():
    """A real site, reachable from here with TLS 1.3 and HTTP/2, whose handshake Vision shows."""
    chosen = os.environ.get("BPRW_VISION_COVER")
    if chosen:
        return chosen
    for name in ("www.microsoft.com", "www.bing.com", "www.apple.com"):
        try:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["h2"])
            with context.wrap_socket(socket.create_connection((name, 443), 6), server_hostname=name) as s:
                if s.selected_alpn_protocol() == "h2":
                    return name + ":443"
        except OSError:
            pass
    raise RuntimeError("no cover site for Vision is reachable (set BPRW_VISION_COVER=host:443)")


def https_configs(method, host, port, secret, maps):
    """Native (sing-box here, NaiveProxy there), XHTTP and Vision (Xray on both). Everything that the two
    sides must agree on follows from the tunnel's secret, so the same tunnel is the same after a restart."""
    def derive(label, n=32):
        return hashlib.sha256(f"{label}:{secret}".encode()).hexdigest()[:n]

    inner = f"127.0.0.1:{20000 + int(derive('inner', 8), 16) % 10000}"
    server = {"bind_addr": inner, "transport": "tcp", "token": secret, "ports": [f"{a}={b}" for a, b in maps]}
    client = {"remote_addr": inner, "transport": "tcp", "token": secret, "connection_pool": 8, "retry_interval": 2}
    ca = None
    if method == "naive":
        crt, key = https_certificate(host)
        user, password = "bp" + derive("user", 8), derive("password", 24)
        outside = {"binary": helper("sing-box"), "listen": f"0.0.0.0:{port}", "username": user,
                   "password": password, "certificate": crt, "key": key}
        inside = {"binary": "@naive@", "server": f"{host}:{port}", "username": user, "password": password,
                  "ca_file": "@ca@"}
        section, ca = "naive", crt
    else:
        h = derive("uuid")
        uuid = f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"
        program = helper("xray")
        inside = {"binary": "@xray@", "server": f"{host}:{port}", "mode": method, "uuid": uuid}
        outside = {"binary": program, "listen": f"0.0.0.0:{port}", "mode": method, "uuid": uuid}
        if method == "xhttp":
            name = "www.bing.com"
            crt, key = https_certificate(name)
            path = "/" + derive("path", 16)
            outside.update(server_name=name, path=path, certificate=crt, key=key)
            inside.update(server_name=name, path=path, ca_file="@ca@")
            ca = crt
        else:
            cover = vision_cover()
            name = cover.rsplit(":", 1)[0]
            private = base64.urlsafe_b64encode(hashlib.sha256(f"x25519:{secret}".encode()).digest()).decode().rstrip("=")
            out = subprocess.run([program, "x25519", "-i", private], capture_output=True, text=True).stdout
            values = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
            public = next((v.strip() for k, v in values.items() if "public" in k.lower()), None)
            private = next((v.strip() for k, v in values.items() if "private" in k.lower()), private)
            if not public:
                raise RuntimeError("xray did not make the Vision key")
            outside.update(server_name=name, private_key=private, target=cover, short_id=derive("short", 16))
            inside.update(server_name=name, public_key=public, short_id=derive("short", 16))
        section = "xray"
    client_text = toml("client", client) + toml("client." + section, inside)
    if ca:
        with open(ca, "rb") as f:
            client_text += "# bprw-ca: " + base64.b64encode(f.read()).decode() + "\n"
    return toml("server", server) + toml("server." + section, outside), client_text


def local_helpers(config, folder):
    """On the foreign server: put this image's helper programs and the tunnel's CA where its config says."""
    for name in ("naive", "xray"):
        if f"@{name}@" in config:
            found = sorted(glob.glob(os.path.join(os.environ.get("BPRW_HELPERS", "/usr/local/lib/backpack/helpers"),
                                                  name, "*", name)))
            if not found:
                raise RuntimeError(f"this server has no {name} helper")
            config = config.replace(f"@{name}@", found[-1])
    ca = re.search(r"(?m)^# bprw-ca: (\S+)$", config)
    if ca:
        path = os.path.join(folder, "ca.pem")
        with open(path, "wb") as f:
            f.write(base64.b64decode(ca.group(1)))
        config = config.replace("@ca@", path)
    return config


CT_PINNED = ("quic-datagram", "atlas", "helios")   # C-Tunnel methods that need a pinned TLS 1.3 listener


def identity_pin():
    """The SHA-256 of this server's public key, which C-Tunnel's pinned methods check."""
    public = subprocess.run(["openssl", "x509", "-in", certificate()[0], "-pubkey", "-noout"],
                            check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public,
                         check=True, capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()


def ctunnel_configs(method, host, port, secret, maps):
    """The env files of C-Tunnel's engine: reverse, so this server listens and the foreign one dials."""
    name = "bp" + hashlib.sha256(secret.encode()).hexdigest()[:8]
    forwards = " ".join(f"{a.rsplit(':', 1)[1]}={b.rsplit(':', 1)[1]}" for a, b in maps)

    def env(role, **more):
        values = {"NAME": name, "DEV": "ct-" + name, "ROLE": role, "KIND": method, "PORT": port,
                  "SECRET": secret, "REVERSE": 1, "PROFILE": "turbo", "FORWARDS": forwards, **more}
        return "".join(f'{k}="{v}"\n' for k, v in values.items())

    pinned = method in CT_PINNED
    return (env("iran", **({"STREAM_TLS": 1} if pinned else {})),
            env("kharej", REMOTE_IP=host, **({"STREAM_TLS": 1, "STREAM_PIN": identity_pin()} if pinned else {})))


def configs(spec, host, port, secret, maps):
    """maps: [(listen on Iran, target on the foreign server)] -> (iran config, foreign config)."""
    core, method = spec.split("/", 1)
    if core == "ctunnel":
        return ctunnel_configs(method, host, port, secret, maps)
    if core == "backpack" and method in HTTPS_METHODS:
        return https_configs(method, host, port, secret, maps)
    if core == "backpack":
        extra = MUX_EXTRA.get(method, "")
        method = "tcpmux" if extra else method
        server = {"bind_addr": f"0.0.0.0:{port}", "transport": method, "token": secret,
                  "ports": [f"{a}={b}" for a, b in maps], "log_level": "info"}
        if method in ("wss", "wssmux", "quic"):
            server["tls_cert"], server["tls_key"] = certificate()
        client = {"remote_addr": f"{host}:{port}", "transport": method, "token": secret,
                  "connection_pool": 8, "retry_interval": 2, "log_level": "info"}
        return toml("server", server) + extra, toml("client", client) + extra
    server = {"mode": "server", "tunnel_key": secret,
              "listeners": [{"addr": f"0.0.0.0:{port}", "transport": method,
                             "maps": [{"type": "tcp", "bind": a, "target": b} for a, b in maps]}]}
    client = {"mode": "client", "tunnel_key": secret,
              "paths": [{"addr": f"{host}:{port}", "transport": method, "connection_pool": 4, "retry_interval": 2}],
              "allowed_targets": sorted({b for _, b in maps})}
    return json.dumps(server), json.dumps(client)


def new_secret(spec):
    if spec.startswith("ctunnel/"):
        return secrets.token_hex(32)
    if not spec.startswith("eztunnel/"):
        return secrets.token_hex(24)
    # EZTunnel's own key format: 24 symbols and a check symbol (its src/tunnel_key.rs)
    alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
    data = "".join(secrets.choice(alphabet) for _ in range(24))
    data += alphabet[hashlib.blake2s(b"eztunnel tunnel key check\0" + data.encode()).digest()[0] & 31]
    return "-".join(data[i:i + 5] for i in range(0, 25, 5))


class Tunnel:
    """One running core process with its own configuration file and log."""

    def __init__(self, spec, config, log=None):
        if spec not in ALL:
            raise ValueError("unknown tunnel " + spec)
        core = spec.split("/")[0]
        self.dir = tempfile.mkdtemp(prefix="bprw-")
        path = os.path.join(self.dir, "config." + {"backpack": "toml", "ctunnel": "env"}.get(core, "json"))
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:   # it holds the key
            f.write(local_helpers(config, self.dir) if core == "backpack" else config)
        if core == "ctunnel" and 'ROLE="iran"' in config and 'STREAM_TLS="1"' in config:
            identity = os.path.join(self.dir, "transport-identity.pem")
            with os.fdopen(os.open(identity, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
                for part in certificate():
                    with open(part, "rb") as source:
                        f.write(source.read())
        self.log = log or os.path.join(self.dir, "log")
        args = [binary(core), {"backpack": "-c", "ctunnel": "-config"}.get(core, "--config"), path]
        self.proc = subprocess.Popen(args, stdout=open(self.log, "wb"), stderr=subprocess.STDOUT, cwd=self.dir)

    def tail(self, secret="", lines=3):
        with open(self.log, errors="replace") as f:
            text = re.sub(r"\x1b\[[0-9;]*m", "", f.read())
            out = " | ".join(x.strip() for x in text.splitlines()[-lines:])
        return out.replace(secret, "***") if secret else out

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


# --- DNS tunnels (and SlipGate's NaiveProxy): client side (Iran) -----------------------------------------------------------
# Here the direction is the other way round: SlipGate and MasterDnsVPN serve on the foreign server,
# and this server runs their clients, which give a local SOCKS5 proxy. The clients and their settings
# come from the foreign server over the link, so nothing has to be downloaded from GitHub.
DNS_CLIENTS = ["vaydns-client", "slipstream-client", "soar-client", "masterdnsvpn-client", "noizdns-client",
               "naive-client"]
SSH_HOST = "127.0.0.2"   # where the foreign server's tunnel sshd listens


def client_of(method):
    if method == "masterdns":
        return "masterdnsvpn-client"
    return {"dnstt": "vaydns-client", "vaydns": "vaydns-client", "noizdns": "noizdns-client",
            "slipstream": "slipstream-client", "soar": "soar-client", "naive": "naive-client"}[method.split("-")[0]]


def resolvers():
    """The resolvers the user set, else those of this system and two public ones that answer."""
    set_by_user = (load("iran.json") or {}).get("resolvers")
    if set_by_user:
        return set_by_user
    found = []
    try:
        with open("/etc/resolv.conf") as f:
            found = [x.split()[1] + ":53" for x in f if x.startswith("nameserver") and len(x.split()) > 1
                     and public(x.split()[1])]
    except OSError:
        pass
    found += [r for r in ("8.8.8.8:53", "1.1.1.1:53") if r not in found]
    alive = [r for r in found if dns_answers(r)]
    return alive or found


def dns_answers(resolver):
    host, _, port = resolver.rpartition(":")
    query = secrets.token_bytes(2) + b"\x01\x00\x00\x01" + bytes(6) + b"\x06google\x03com\x00\x00\x01\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.sendto(query, (host, int(port)))
            return sock.recv(512)[:2] == query[:2]
    except (OSError, ValueError):
        return False


def parse_resolvers(text):
    out = []
    for item in text.replace(" ", "").split(","):
        host, _, port = item.partition(":")
        try:
            ipaddress.IPv4Address(host)
            port = int(port or 53)
            assert 0 < port < 65536
        except (ValueError, AssertionError):
            die(f"bad resolver '{item}'. Example: 2.188.21.130,8.8.8.8:53")
        out.append(f"{host}:{port}")
    return out


class DnsTunnel:
    """The client of one DNS tunnel (and ssh on top of it, for the -ssh ones)."""

    def __init__(self, spec, info, listen, servers, log=None):
        method = spec.split("/")[1]
        self.dir = tempfile.mkdtemp(prefix="bprw-")
        self.log, self.procs, self.auth, self.ssh = log or os.path.join(self.dir, "log"), [], None, None
        self.through_proxy = method == "naive-ssh"
        host, _, port = listen.rpartition(":")
        program = binary(client_of(method))
        if method == "masterdns":
            self.start(self.masterdns(program, info, host, port, servers))
            return
        tag = info["tunnels"].get(method) or die(f"the foreign server does not run {method}")
        kind, backend = method.split("-")
        inner = f"127.0.0.1:{free_port()}" if backend == "ssh" else listen
        if kind == "naive":
            args = self.naive(program, info, tag, inner, backend)
        elif kind == "noizdns":
            args = [program, "-domain", tag["domain"], "-pubkey", tag["pubkey"], "-udp", ",".join(servers),
                    "-listen", inner]
        elif kind in ("dnstt", "vaydns"):
            args = [program, "-pubkey", tag["pubkey"], "-domain", tag["domain"], "-listen", inner]
            for r in servers:
                args += ["-udp", r]
            args += ["-dnstt-compat"] if kind == "dnstt" else ["-idle-timeout", "10s", "-keepalive", "2s"]
        elif kind == "slipstream":
            cert = os.path.join(self.dir, "cert.pem")
            with open(cert, "w") as f:
                f.write(tag["cert"])
            ih, _, ip = inner.rpartition(":")
            args = [program, "--domain", tag["domain"], "--cert", cert, "--tcp-listen-host", ih, "--tcp-listen-port", ip]
            for r in servers:
                args += ["--resolver", r]
        else:
            args = [program, "-domain", tag["domain"], "-pubkey", tag["pubkey"], "-udp", ",".join(servers),
                    "-listen", inner] + (["-forward", SSH_HOST + ":22"] if backend == "ssh" else [])
        self.start(args)
        if backend == "socks":
            self.auth = (info["user"], info["password"])
        elif backend == "ssh":
            self.ssh = (info, listen, inner)   # started once the tunnel's port is up

    def masterdns(self, program, info, host, port, servers):
        text = info.get("masterdns") or die("the foreign server does not run MasterDnsVPN")
        for key, value in (("LISTEN_IP", json.dumps(host)), ("LISTEN_PORT", port), ("SOCKS5_AUTH", "false"),
                           ("PROTOCOL_TYPE", '"SOCKS5"')):
            text = re.sub(rf"(?m)^{key} *=.*$", lambda _: f"{key} = {value}", text)
        config, listing = os.path.join(self.dir, "client.toml"), os.path.join(self.dir, "resolvers.txt")
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(text)
        with open(listing, "w") as f:
            f.write("\n".join(servers) + "\n")
        return [program, "-config", config, "-resolvers", listing]

    def naive(self, program, info, tag, listen, backend):
        """NaiveProxy goes straight to the foreign server's HTTPS port; the password stays in a 0600 file."""
        def login(value):
            return urllib.parse.quote(value, safe="")

        creds = f"{login(info['user'])}:{login(info['password'])}@"
        config = os.path.join(self.dir, "naive.json")
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            json.dump({"listen": f"socks://{creds if backend == 'socks' else ''}{listen}",
                       "proxy": f"https://{creds}{tag['domain']}"}, f)
        return [program, config]

    def start(self, args, env=None, own_session=False):
        with open(self.log, "ab") as log:
            self.procs.append(subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                               cwd=self.dir, env=env, start_new_session=own_session))

    def step(self):
        """Starts ssh when its tunnel is ready (and again if it ends)."""
        if not self.ssh or (len(self.procs) > 1 and self.procs[-1].poll() is None):
            return
        info, listen, inner = self.ssh
        try:
            socket.create_connection(("127.0.0.1", int(inner.rsplit(":", 1)[1])), 1).close()
        except OSError:
            return
        del self.procs[1:]
        askpass, known = os.path.join(self.dir, "askpass"), os.path.join(self.dir, "known_hosts")
        with os.fdopen(os.open(askpass, os.O_WRONLY | os.O_CREAT, 0o700), "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$BPRW_SSH_PASSWORD"\n')
        with open(known, "w") as f:
            f.write("bprw " + info["ssh_hostkey"].strip() + "\n")
        env = {**os.environ, "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0",
               "BPRW_SSH_PASSWORD": info["password"]}
        host, _, port = inner.rpartition(":")
        if self.through_proxy:   # naive's local port is a SOCKS5 proxy: ssh asks it for the server's sshd
            pipe = " ".join(shlex.quote(x) for x in (sys.executable, os.path.abspath(__file__), "socks-pipe", port))
            extra, host, port = ["-o", f"ProxyCommand={pipe} %h %p"], SSH_HOST, "22"
        else:
            extra = []
        self.start(["ssh", *extra, "-F", "/dev/null", "-N", "-D", listen, "-p", port, "-l", info["user"],
                    "-o", "HostKeyAlias=bprw", "-o", f"UserKnownHostsFile={known}", "-o", "StrictHostKeyChecking=yes",
                    "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                    "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30", host], env,
                   own_session=True)   # no terminal, so that older ssh uses SSH_ASKPASS too

    def alive(self):
        return self.procs[0].poll() is None

    def tail(self, secret="", lines=3):
        with open(self.log, errors="replace") as f:
            text = re.sub(r"\x1b\[[0-9;]*m", "", f.read())
        out = " | ".join(x.strip() for x in text.splitlines()[-lines:])
        return out.replace(secret, "***") if secret else out

    def stop(self):
        for proc in reversed(self.procs):
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


def socks_open(port, auth, host, target_port, timeout):
    """A connection to host:target_port through the SOCKS5 proxy on this machine."""
    sock = socket.create_connection(("127.0.0.1", port), 5)
    try:
        sock.settimeout(timeout)
        f = sock.makefile("rb")

        def need(n):
            data = f.read(n)
            if len(data) != n:
                raise OSError("the proxy closed the connection")
            return data

        sock.sendall(b"\x05\x01" + (b"\x02" if auth else b"\x00"))
        if need(2) != (b"\x05\x02" if auth else b"\x05\x00"):
            raise OSError("the proxy refused the login method")
        if auth:
            user, password = (x.encode() for x in auth)
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
            if need(2)[1] != 0:
                raise OSError("wrong proxy password")
        name = host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + target_port.to_bytes(2, "big"))
        reply = need(4)
        if reply[1] != 0:
            raise OSError(f"the proxy could not connect (code {reply[1]})")
        need({1: 4, 4: 16}.get(reply[3]) or need(1)[0])
        need(2)
        return sock, f
    except BaseException:
        sock.close()
        raise


def http_through(port, auth, url, timeout, upload=0):
    u = urllib.parse.urlsplit(url)
    sock, f = socks_open(port, auth, u.hostname, u.port or 80, timeout)
    with sock:
        start = time.monotonic()
        head = (f"{'POST' if upload else 'GET'} {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1\r\n"
                f"Host: {u.netloc}\r\nUser-Agent: bprw\r\nConnection: close\r\n"
                + (f"Content-Length: {upload}\r\n" if upload else "") + "\r\n")
        sock.sendall(head.encode() + os.urandom(upload))
        status = f.readline().split()
        if len(status) < 2 or status[1] != b"200":
            raise OSError("the test address answered " + b" ".join(status[1:]).decode(errors="replace"))
        length = None
        while (line := f.readline()) not in (b"\r\n", b""):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        first = time.monotonic()
        got = 0
        while length is None or got < length:
            chunk = f.read1(65536)
            if not chunk:
                break
            got += len(chunk)
            if time.monotonic() - start > timeout:
                raise OSError("too slow")
        if length and got < length:
            raise OSError("the download was cut")
        end = time.monotonic()
    return got, first - start, end - start


def cmd_socks_pipe(args):
    """stdin/stdout to host:port through a local SOCKS5 proxy (ssh's ProxyCommand)."""
    sock, f = socks_open(args.proxy, None, args.host, args.port, 30)
    sock.settimeout(None)

    def up():
        while data := os.read(0, 65536):
            sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)

    threading.Thread(target=up, daemon=True).start()
    while data := f.read1(65536):
        while data:
            data = data[os.write(1, data):]


def measure_dns(port, tunnel, wait=45):
    """Through the proxy to the public internet: time of a small request, and speed both ways."""
    base = os.environ.get("BPRW_TEST_URL", "http://speed.cloudflare.com")
    end = time.time() + wait
    while True:
        if not tunnel.alive():
            raise RuntimeError("the client stopped")
        tunnel.step()
        try:
            _, ms, _ = http_through(port, tunnel.auth, base + "/__down?bytes=1", 15)
            break
        except OSError as e:
            if time.time() > end:
                raise RuntimeError(f"no connection through the tunnel ({e})")
            time.sleep(1)
    size, up_size = 100_000, 30_000
    got, _, took = http_through(port, tunnel.auth, f"{base}/__down?bytes={size}", 60)
    _, _, up_took = http_through(port, tunnel.auth, base + "/__up", 60, up_size)
    return {"ms": round(ms * 1000, 1), "down": round(got * 8 / 1e6 / took, 3),
            "up": round(up_size * 8 / 1e6 / up_took, 3)}


def fetch_dns(agent):
    """The DNS tunnels of the foreign server, and their client programs, over the link."""
    info = agent.call(cmd="dns")["info"]
    bin_dir = os.path.join(data_dir(), "bin")
    os.makedirs(bin_dir, exist_ok=True)
    for name, (size, digest) in info.pop("clients").items():
        if name not in DNS_CLIENTS or (BIN_DIR and os.access(os.path.join(BIN_DIR, name), os.X_OK)):
            continue
        dest = os.path.join(bin_dir, name)
        try:
            with open(dest, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() == digest:
                    continue
        except FileNotFoundError:
            pass
        say(f"copying {name} from the foreign server ({size // MB + 1} MB)")
        data = bytearray()
        while len(data) < size <= 64 * MB:
            chunk = base64.b64decode(agent.call(cmd="file", name=name, offset=len(data))["data"])
            if not chunk:
                break
            data += chunk
        if hashlib.sha256(data).hexdigest() != digest:
            die(f"{name} arrived damaged")
        with open(dest + ".tmp", "wb") as f:
            f.write(data)
        os.chmod(dest + ".tmp", 0o755)
        os.replace(dest + ".tmp", dest)
    save("dns.json", info)
    return info


def run_dns(spec, info, servers):
    method, tunnel = spec.split("/")[1], None
    try:
        port = free_port()
        tunnel = DnsTunnel(spec, info, f"127.0.0.1:{port}", servers)
        return {"spec": spec, "ok": True, **measure_dns(port, tunnel)}
    except (RuntimeError, OSError, SystemExit) as e:
        return {"spec": spec, "ok": False, "why": str(e).replace("error: ", "") or type(e).__name__,
                "log": tunnel.tail(info.get("password", "")) if tunnel else ""}
    finally:
        if tunnel:
            tunnel.stop()


# --- DNS tunnels: foreign side -------------------------------------------------------------------
CLIENT_DIR = os.environ.get("BPRW_CLIENTS", "/usr/local/share/bprw/clients")


def dns_info():
    """What this server's SlipGate runs, read from its own files."""
    root = os.environ.get("BPRW_SLIPGATE", "/opt/slipgate/etc/slipgate")
    data = os.environ.get("BPRW_SLIPGATE_DATA", "/etc/x-ui/slipgate")

    def text(*path):
        try:
            with open(os.path.join(data, *path)) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    try:
        with open(os.path.join(root, "config.json")) as f:
            config = json.load(f)
    except FileNotFoundError:
        raise RuntimeError("SlipGate does not run here (set SLIPGATE_DOMAIN; Fly.io only)")
    info = {"tunnels": {}, "user": config["users"][0]["username"], "password": config["users"][0]["password"],
            "masterdns": "", "ssh_hostkey": " ".join(text("ssh_host_ed25519_key.pub").split()[:2]), "clients": {}}
    for t in config["tunnels"]:
        if t["tag"] == "masterdns":
            info["masterdns"] = text("masterdns", "client_config.toml")
        elif t["transport"] in ("dnstt", "vaydns", "soar"):
            info["tunnels"][t["tag"]] = {"domain": t["domain"], "pubkey": t[t["transport"]]["public_key"]}
            if t["transport"] == "dnstt":   # the same server answers NoizDNS clients
                info["tunnels"]["noiz" + "dns-" + t["tag"].split("-")[1]] = info["tunnels"][t["tag"]]
        elif t["transport"] == "naive":
            info["tunnels"][t["tag"]] = {"domain": t["domain"]}
        elif t["transport"] == "slipstream":
            info["tunnels"][t["tag"]] = {"domain": t["domain"], "cert": text("certs", t["domain"] + ".crt")}
    title = ""
    for line in text("links.txt").splitlines():
        line = line.strip()
        found = re.search(r"slipnet://[A-Za-z0-9+/=_-]+", line)
        if found:
            info.setdefault("links", []).append([title or "client", found.group()])
            title = ""
        elif line:
            title = re.sub(r"[\[\]]", "", line).strip(" :")[:60]
    for name in DNS_CLIENTS:
        try:
            with open(os.path.join(CLIENT_DIR, name), "rb") as f:
                blob = f.read()
            info["clients"][name] = [len(blob), hashlib.sha256(blob).hexdigest()]
        except FileNotFoundError:
            pass
    return info


def client_chunk(name, offset):
    if name not in DNS_CLIENTS:
        raise ValueError("unknown file")
    with open(os.path.join(CLIENT_DIR, name), "rb") as f:
        f.seek(int(offset))
        return base64.b64encode(f.read(512 * 1024)).decode()


# --- QR codes (byte mode, error correction L; no extra package needed) --------------------------
QR_ECC = [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30,
          30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30]
QR_BLOCKS = [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17,
             18, 19, 19, 20, 21, 22, 24, 25]


def qr_raw_modules(version):
    result = (16 * version + 128) * version + 64
    if version >= 2:
        n = version // 7 + 2
        result -= (25 * n - 10) * n - 55
        if version >= 7:
            result -= 36
    return result


def gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def rs_remainder(data, degree):
    divisor, root = [0] * (degree - 1) + [1], 1
    for _ in range(degree):
        for j in range(degree):
            divisor[j] = gf_mul(divisor[j], root) ^ (divisor[j + 1] if j + 1 < degree else 0)
        root = gf_mul(root, 2)
    result = [0] * degree
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, d in enumerate(divisor):
            result[i] ^= gf_mul(d, factor)
    return result


def qr_matrix(text):
    """The QR code of a text: a square list of rows of booleans (True is dark)."""
    data = text.encode()
    for version in range(1, 41):
        capacity = qr_raw_modules(version) // 8 - QR_ECC[version - 1] * QR_BLOCKS[version - 1]
        count_bits = 8 if version < 10 else 16
        if 4 + count_bits + 8 * len(data) <= capacity * 8:
            break
    else:
        raise ValueError("too long for a QR code")
    bits = "0100" + format(len(data), f"0{count_bits}b") + "".join(format(b, "08b") for b in data)
    bits += "0" * min(4, capacity * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    words = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    words += [(0xEC, 0x11)[i % 2] for i in range(capacity - len(words))]

    # split into blocks, add the Reed-Solomon words, interleave
    ecc, count, raw = QR_ECC[version - 1], QR_BLOCKS[version - 1], qr_raw_modules(version) // 8
    short, short_len = count - raw % count, raw // count - ecc
    blocks, at = [], 0
    for i in range(count):
        block = words[at:at + short_len + (i >= short)]
        at += len(block)
        blocks.append((block, rs_remainder(block, ecc)))
    stream = [b[i] for i in range(short_len + 1) for b, _ in blocks if i < len(b)]
    stream += [e[i] for i in range(ecc) for _, e in blocks]

    size = version * 4 + 17
    grid = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(x, y, dark):
        grid[y][x], fixed[y][x] = bool(dark), True

    for i in range(size):   # timing lines
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):   # finder patterns
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= cx + dx < size and 0 <= cy + dy < size:
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    if version > 1:   # alignment patterns
        n = version // 7 + 2
        step = 26 if version == 32 else (version * 4 + n * 2 + 1) // (n * 2 - 2) * 2
        places = [6] + [size - 7 - i * step for i in range(n - 1)][::-1]
        for i, cx in enumerate(places):
            for j, cy in enumerate(places):
                if (i, j) not in ((0, 0), (0, n - 1), (n - 1, 0)):
                    for dy in range(-2, 3):
                        for dx in range(-2, 3):
                            put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        v = version << 12 | rem
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            put(a, b, v >> i & 1)
            put(b, a, v >> i & 1)

    def format_bits(mask):
        rem = data5 = 1 << 3 | mask   # 01 = level L
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        f = (data5 << 10 | rem) ^ 0x5412
        bit = lambda i: f >> i & 1
        for i in range(6):
            put(8, i, bit(i))
        put(8, 7, bit(6))
        put(8, 8, bit(7))
        put(7, 8, bit(8))
        for i in range(9, 15):
            put(14 - i, 8, bit(i))
        for i in range(8):
            put(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            put(8, size - 15 + i, bit(i))
        put(8, size - 8, True)

    format_bits(0)
    i = 0
    for right in range(size - 1, 0, -2):   # the data, zigzag from the bottom right
        if right <= 6:
            right -= 1
        for step_ in range(size):
            for x in (right, right - 1):
                y = size - 1 - step_ if (right + 1) & 2 == 0 else step_
                if not fixed[y][x] and i < len(stream) * 8:
                    grid[y][x] = bool(stream[i >> 3] >> (7 - (i & 7)) & 1)
                    i += 1
    masks = [lambda x, y: (x + y) % 2, lambda x, y: y % 2, lambda x, y: x % 3, lambda x, y: (x + y) % 3,
             lambda x, y: (x // 3 + y // 2) % 2, lambda x, y: x * y % 2 + x * y % 3,
             lambda x, y: (x * y % 2 + x * y % 3) % 2, lambda x, y: ((x + y) % 2 + x * y % 3) % 2]

    def penalty(g):
        lines = ["".join("1" if c else "0" for c in row) for row in g]
        lines += ["".join(col) for col in zip(*lines)]
        score = sum(len(m.group()) - 2 for line in lines for m in re.finditer(r"0{5,}|1{5,}", line))
        score += 40 * sum(line.count("00001011101") + line.count("10111010000") for line in lines)
        score += 3 * sum(g[y][x] == g[y][x + 1] == g[y + 1][x] == g[y + 1][x + 1]
                         for y in range(size - 1) for x in range(size - 1))
        dark = sum(map(sum, g))
        return score + 10 * (abs(dark * 20 - size * size * 10) // (size * size))

    def masked(mask):
        format_bits(mask)
        return [[c != (not fixed[y][x] and masks[mask](x, y) == 0) for x, c in enumerate(row)]
                for y, row in enumerate(grid)]

    return min((masked(m) for m in range(8)), key=penalty)


def qr_svg(text):
    grid = qr_matrix(text)
    side = len(grid) + 8
    path = "".join(f"M{x + 4},{y + 4}h1v1h-1z" for y, row in enumerate(grid) for x, dark in enumerate(row) if dark)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {side} {side}" shape-rendering="crispEdges">'
            f'<rect width="{side}" height="{side}" fill="#fff"/><path d="{path}" fill="#000"/></svg>')


def qr_lines(text):
    """The QR code for a terminal: two rows per character line, black on white."""
    grid = qr_matrix(text)
    side = len(grid) + 4
    full = [[False] * side] * 2 + [[False] * 2 + row + [False] * 2 for row in grid] + [[False] * side] * 3
    chars = {(False, False): " ", (True, False): "\u2580", (False, True): "\u2584", (True, True): "\u2588"}
    return ["\x1b[30;107m" + "".join(chars[p] for p in zip(full[y], full[y + 1])) + "\x1b[0m"
            for y in range(0, side, 2)]


def show_qr(text):
    try:
        lines = qr_lines(text)
    except ValueError as e:
        return say(f"({e})")
    width = len(qr_matrix(text)) + 4
    if shutil.get_terminal_size().columns < width:
        return say(f"(the terminal is too narrow for this QR code: widen it to {width} columns or use the web panel)")
    say("\n".join(lines))


def links():
    """Everything a phone or the other server takes: [(id, title, text)]. They hold passwords."""
    cfg = config()
    out = [("bprw", "Link of the foreign server (BPRW_LINK)", make_link(cfg))]
    info = load("dns.json") or {}
    for name, t in tunnels().items():
        if t["spec"].startswith("dns/") and t["spec"].endswith("-socks") and info:
            host, _, port = t["listen"].rpartition(":")
            host = cfg["host"] if host == "0.0.0.0" else "127.0.0.1"
            user, password = (urllib.parse.quote(info[k], safe="") for k in ("user", "password"))
            out.append(("proxy:" + name, f"SOCKS5 proxy of {name}", f"socks5://{user}:{password}@{host}:{port}"))
    for i, (title, text) in enumerate(info.get("links", [])):
        out.append((f"slipnet:{i}", "SlipNet: " + title, text))
    return out


def cmd_qr(args):
    found = links()
    if args.which:
        found = [x for x in found if x[0] == args.which or x[0].split(":")[0] == args.which]
        if not found:
            die("no such link; 'bprw qr' lists them")
    elif len(found) > 1:
        say("Links:\n" + "\n".join(f"  {i:<12}{title}" for i, title, _ in found))
        return say("\nShow one with: bprw qr <name>")
    for _, title, text in found:
        say(f"\n{title}\n{text}\n")
        show_qr(text)


# --- control channel ---------------------------------------------------------------------------
def certificate():
    crt, key = os.path.join(data_dir(), "cert.pem"), os.path.join(data_dir(), "key.pem")
    if not (os.path.exists(crt) and os.path.exists(key)):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "3650", "-subj", "/CN=www.bing.com", "-keyout", key, "-out", crt],
                       check=True, capture_output=True)
        os.chmod(key, 0o600)
    return crt, key


def fingerprint():
    with open(certificate()[0]) as f:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()


def make_link(cfg):
    body = {"v": 1, "h": cfg["host"], "p": cfg["port"], "t": cfg["token"], "f": fingerprint(),
            "c": enabled_cores()}
    return "bprw://" + base64.urlsafe_b64encode(json.dumps(body, separators=(",", ":")).encode()).decode().rstrip("=")


def parse_link(text):
    text = "".join(text.split()).strip("'\"")
    if not text.startswith("bprw://"):
        die("the link must start with bprw://")
    try:
        raw = text[7:]
        link = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        assert link["v"] == 1
        return link
    except Exception:
        die("the link is damaged or from another version")


class Channel:
    def __init__(self, sock):
        self.sock, self.file = sock, sock.makefile("rb")
        self.lock = threading.Lock()

    def send(self, **msg):
        self.sock.sendall(json.dumps(msg).encode() + b"\n")

    def recv(self):
        line = self.file.readline(1 << 20)
        if not line.endswith(b"\n"):
            raise ConnectionError("connection closed")
        return json.loads(line)

    def call(self, **msg):
        with self.lock:
            self.send(**msg)
            reply = self.recv()
        if reply.get("error"):
            raise RuntimeError("foreign server: " + reply["error"])
        return reply

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class Controller:
    """Listens on the Iran server and keeps the newest authenticated foreign server."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(*certificate())
        self.sock = socket.create_server(("0.0.0.0", cfg["port"]))
        self.agents = queue.Queue()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.greet, args=(conn,), daemon=True).start()

    def greet(self, conn):
        try:
            conn.settimeout(15)
            ch = Channel(self.ctx.wrap_socket(conn, server_side=True))
            hello = ch.recv()
            if not hmac.compare_digest(str(hello.get("token", "")), self.cfg["token"]):
                return ch.close()
            ch.sock.settimeout(60)
            self.agents.put(ch)
        except (OSError, ValueError, AttributeError):
            conn.close()

    def agent(self, timeout=None):
        ch = self.agents.get(timeout=timeout)
        while not self.agents.empty():
            ch.close()
            ch = self.agents.get()
        return ch


def public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and a.is_global
    except ValueError:
        return False


def detect_ip():
    """This server's public IPv4: the address of the default route, else what outside services see."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("1.1.1.1", 53))   # picks a route, sends nothing
            ip = sock.getsockname()[0]
        if public(ip):
            return ip
    except OSError:
        pass
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                ip = r.read(64).decode().strip()
            if public(ip):
                return ip
        except (OSError, ValueError):
            pass
    return None


def config(host=None, port=None, tunnel_port=None, need_host=True):
    """The settings of this Iran server, made on first use."""
    cfg = load("iran.json") or {"token": secrets.token_urlsafe(24), "port": 8880, "tunnel_port": 8881}
    before = dict(cfg)
    if need_host or host:
        cfg["host"] = host or cfg.get("host") or detect_ip() or die(
            "could not find this server's public IP: run 'bprw link --host <IP>'")
    cfg["port"] = port or cfg["port"]
    cfg["tunnel_port"] = tunnel_port or cfg["tunnel_port"]
    if cfg != before or not os.path.exists(os.path.join(data_dir(), "iran.json")):
        save("iran.json", cfg)
    return cfg


# --- test target (foreign side) ----------------------------------------------------------------
def serve_target():
    srv = socket.create_server(("127.0.0.1", 0))

    def handle(c):
        with c:
            c.settimeout(30)
            f = c.makefile("rb")
            try:
                for line in f:
                    cmd, _, arg = line.decode().strip().partition(" ")
                    if cmd == "PING":
                        c.sendall(b"PONG\n")
                    elif cmd == "DOWN":
                        n = min(int(arg), 64 * MB)
                        block = os.urandom(65536)
                        while n > 0:
                            c.sendall(block[:n])
                            n -= len(block)
                    elif cmd == "UP":
                        n = min(int(arg), 64 * MB)
                        while n > 0:
                            got = len(f.read(min(n, 65536)))
                            if not got:
                                return
                            n -= got
                        c.sendall(b"OK\n")
            except (OSError, ValueError):
                pass

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    number = srv.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", number))

    def echo():
        while True:
            try:
                data, peer = udp.recvfrom(2048)
                udp.sendto(data, peer)
            except OSError:
                time.sleep(0.1)

    threading.Thread(target=echo, daemon=True).start()
    return number


def read_exact(f, n):
    while n > 0:
        got = len(f.read(min(n, 65536)))
        if not got:
            raise ConnectionError("cut")
        n -= got


def measure(port, size, tunnel, wait=30):
    """Waits for the tunnel to carry data, then latency (ms) and speed (Mbit/s) both ways."""
    end = time.time() + wait
    while True:
        if tunnel.proc.poll() is not None:
            raise RuntimeError("the core stopped on the Iran server")
        try:
            with socket.create_connection(("127.0.0.1", port), 3) as c:
                c.settimeout(4)
                c.sendall(b"PING\n")
                if c.makefile("rb").readline() == b"PONG\n":
                    break
        except OSError:
            pass
        if time.time() > end:
            raise RuntimeError("no connection through the tunnel")
        time.sleep(0.5)
    with socket.create_connection(("127.0.0.1", port), 10) as c:
        c.settimeout(60)
        f = c.makefile("rb")
        rtt = []
        for _ in range(5):
            t = time.monotonic()
            c.sendall(b"PING\n")
            if f.readline() != b"PONG\n":
                raise RuntimeError("ping failed")
            rtt.append((time.monotonic() - t) * 1000)
        t = time.monotonic()
        c.sendall(b"DOWN %d\n" % size)
        read_exact(f, size)
        down = size * 8 / 1e6 / (time.monotonic() - t)
        t = time.monotonic()
        c.sendall(b"UP %d\n" % size)
        c.sendall(os.urandom(size))
        if f.readline() != b"OK\n":
            raise RuntimeError("upload failed")
        up = size * 8 / 1e6 / (time.monotonic() - t)
    return {"ms": round(statistics.median(rtt), 1), "down": round(down, 1), "up": round(up, 1)}


def measure_udp(port, tunnel, wait=30):
    """Datagrams only: the round trip, no speed."""
    end, rtt = time.time() + wait, []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        while len(rtt) < 5:
            if tunnel.proc.poll() is not None:
                raise RuntimeError("the core stopped on the Iran server")
            if time.time() > end:
                raise RuntimeError("no datagrams come back through the tunnel")
            probe, start = os.urandom(900), time.monotonic()
            try:
                sock.sendto(probe, ("127.0.0.1", port))
                if sock.recv(2048) == probe:
                    rtt.append((time.monotonic() - start) * 1000)
            except OSError:
                time.sleep(0.3)
    return {"ms": round(statistics.median(rtt), 1), "down": "-", "up": "-"}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_one(spec, cfg, agent, size):
    secret = new_secret(spec)
    local = free_port()
    tunnel = None
    try:
        target = f"127.0.0.1:{agent.call(cmd='target')['port']}"
        server, client = configs(spec, cfg["host"], cfg["tunnel_port"], secret, [(f"127.0.0.1:{local}", target)])
        tunnel = Tunnel(spec, server)
        agent.call(cmd="start", id="test", spec=spec, config=client)
        result = measure_udp(local, tunnel) if spec == "backpack/udp" else measure(local, size, tunnel)
        return {"spec": spec, "ok": True, **result}
    except (RuntimeError, OSError) as e:
        log = tunnel.tail(secret) if tunnel else ""
        if isinstance(e, ConnectionError):
            try:
                agent.call(cmd="ping")
            except (OSError, ValueError, RuntimeError):
                raise ConnectionError("lost the foreign server")
        return {"spec": spec, "ok": False, "why": str(e) or type(e).__name__, "log": log}
    finally:
        try:
            agent.call(cmd="stop", id="test")
        except (OSError, ValueError, RuntimeError):
            pass
        if tunnel:
            tunnel.stop()
            time.sleep(1)


def enabled_cores():
    """The cores this Iran server uses (all of them until the user narrows it down)."""
    chosen = (load("iran.json") or {}).get("cores")
    return [c for c in CORES if not chosen or c in chosen]


def parse_cores(items):
    cores = [c for c in CORES if c in items]
    if not cores or set(items) - set(CORES):
        die("cores are: " + ", ".join(CORES))
    return cores


def select(only):
    if not only:
        return [s for s in ALL if s.split("/")[0] in enabled_cores()]
    picked = []
    for item in only.split(","):
        item = item.strip()
        found = [s for s in ALL if s == item or s.split("/")[0] == item]
        if not found:
            die(f"unknown tunnel '{item}'. Known: {', '.join(ALL)}")
        picked += [s for s in found if s not in picked]
    return picked


def table(results):
    say(f"\n  #  {'tunnel':<23}{'result':<8}{'ping ms':>9}{'down Mbit':>11}{'up Mbit':>9}")
    for i, r in enumerate(results, 1):
        if r["ok"]:
            say(f"{i:>3}  {r['spec']:<23}{'OK':<8}{r['ms']:>9}{r['down']:>11}{r['up']:>9}")
        else:
            say(f"{i:>3}  {r['spec']:<23}{'FAIL':<8}  {r['why']}")


def best(results):
    """The fastest port tunnel; a DNS tunnel (much slower, a proxy) only when nothing else works."""
    good = [r for r in results if r["ok"] and r["spec"] != "backpack/udp"]
    good = [r for r in good if not r["spec"].startswith("dns/")] or good
    return max(good, key=lambda r: (min(r["down"], r["up"]), -r["ms"]))["spec"] if good else None


def has_systemd():
    return ROOT and os.path.isdir("/run/systemd/system")


def service(action, unit="bprw"):
    if has_systemd():
        return subprocess.run(["systemctl", action, unit], capture_output=True).returncode == 0
    return False


def run_tests(cfg, specs, get_agent, size, results, progress=say):
    """Tests one tunnel after the other; get_agent() gives the foreign server's connection."""
    agent = get_agent()
    progress(f"Connected. Testing {len(specs)} tunnels on port {cfg['tunnel_port']}.")
    dns, dns_error, servers = None, "", []
    if any(s.startswith("dns/") for s in specs):
        try:
            dns, servers = fetch_dns(agent), resolvers()
            progress("DNS resolvers: " + ", ".join(servers))
        except RuntimeError as e:
            dns_error = str(e)

    def one(spec):
        if spec.startswith("dns/"):
            return run_dns(spec, dns, servers) if dns else {"spec": spec, "ok": False, "why": dns_error, "log": ""}
        return run_one(spec, cfg, agent, size)

    for i, spec in enumerate(specs, 1):
        progress(f"[{i}/{len(specs)}] {spec} ...")
        try:
            r = one(spec)
        except ConnectionError:
            progress("Lost the foreign server, waiting for it to come back...")
            agent = get_agent()
            r = one(spec)
        results.append(r)
        progress("      " + (f"OK {r['ms']} ms, {r['down']} / {r['up']} Mbit/s" if r["ok"] else f"FAIL: {r['why']}"))
        save("results.json", results)


def cmd_test(args):
    cfg, specs = config(), select(args.only)
    ensure_cores({s.split("/")[0] for s in specs})
    was_running = service("is-active")
    if was_running:
        say("Pausing the panel for the test (the tunnels keep running).")
        service("stop")
    ctl, results = None, []
    try:
        try:
            ctl = Controller(cfg)
        except OSError:
            die("the control port is busy: 'bprw daemon' is running, start the test from the web panel")
        say("Set this on the foreign server, then leave this window open:\n")
        say("  BPRW_LINK=" + make_link(cfg))
        say("\nWaiting for the foreign server...")
        run_tests(cfg, specs, ctl.agent, args.size * MB, results)
        table(results)
        say(f"\nBest: {best(results) or 'none worked'}")
    except KeyboardInterrupt:
        say("\nStopped.")
        table(results)
    finally:
        if ctl:
            ctl.sock.close()
        if was_running:
            service("start")
    return results


# --- permanent tunnels: each one is its own process ------------------------------------------------
# tunnels.json says what should run. The daemon (web panel and control channel) makes it so: with
# systemd every tunnel is a unit bprw-tunnel@NAME, without it a child process of the daemon.
FIRST_PORT = 8901
STORE = threading.RLock()   # tunnels.json is read, changed and written as one step


def tunnels():
    return load("tunnels.json") or {}


def parse_ports(text):
    maps = []
    for item in str(text).split(","):
        listen, _, target = item.strip().partition("=")
        if not listen.isdigit() or not 0 < int(listen) < 65536:
            die(f"bad port '{item}'. Example: 443,8443=2053")
        target = target or listen
        if target.isdigit():
            target = "127.0.0.1:" + target
        if not re.fullmatch(r"[A-Za-z0-9.-]+:[0-9]{1,5}", target):
            die(f"bad target '{target}'")
        maps.append([f"0.0.0.0:{listen}", target])
    return maps


def used_ports(cfg, items):
    ports = {cfg["port"], cfg["tunnel_port"], (load("panel.json") or {}).get("port", 7788)}
    for t in items.values():
        if "listen" in t:
            ports.add(int(t["listen"].rsplit(":", 1)[1]))
        else:
            ports |= {t["port"], *(int(a.rsplit(":", 1)[1]) for a, _ in t["maps"])}
    return ports


def add_tunnel(spec, ports=None, listen=None, port=None):
    with STORE:
        cfg, items = config(), tunnels()
        if spec == "best":
            spec = best(load("results.json") or []) or die("no successful test result yet: run a test first")
        if spec not in ALL:
            die(f"unknown tunnel '{spec}'. Known: {', '.join(ALL)}")
        core, method = spec.split("/")
        if core not in enabled_cores():
            die(f"the core {core} is not enabled on this server")
        used = used_ports(cfg, items)
        if core == "dns":
            info = load("dns.json") or die("run a DNS connection test first")
            binary(client_of(method))
            listen = listen or "127.0.0.1:1080"
            host, _, number = listen.rpartition(":")
            if host not in ("127.0.0.1", "0.0.0.0") or not number.isdigit() or not 0 < int(number) < 65536:
                die("the proxy address is 127.0.0.1:PORT or 0.0.0.0:PORT")
            if host == "0.0.0.0" and method not in ("dnstt-socks", "noizdns-socks", "vaydns-socks",
                                                  "slipstream-socks", "naive-socks"):
                die("this tunnel's proxy has no password: keep it on 127.0.0.1")
            if int(number) in used:
                die(f"port {number} is already used")
            item = {"spec": spec, "listen": listen}
        else:
            if not ports:
                die("give the ports to forward, e.g. 443,8443=2053")
            binary(core)
            maps = parse_ports(ports)
            forwarded = [int(a.rsplit(":", 1)[1]) for a, _ in maps]
            if len(set(forwarded)) != len(forwarded) or used & set(forwarded):
                die("a forwarded port is already used (by another tunnel, the panel or the control channel)")
            taken = used | set(forwarded)
            if port:
                port = int(port)
                if port in taken or not 0 < port < 65536:
                    die(f"tunnel port {port} cannot be used")
            else:
                port = next(n for n in range(FIRST_PORT, 65536) if n not in taken)
            item = {"spec": spec, "maps": maps, "secret": new_secret(spec), "port": port}
        base = f"{core}-{method}"
        name = next(n for n in [base] + [f"{base}-{i}" for i in range(2, 100)] if n not in items)
        items[name] = {**item, "on": True, "gen": int(time.time())}
        save("tunnels.json", items)
        return name


def change_tunnel(name, action):
    with STORE:
        items = tunnels()
        t = items.get(name) or die(f"no tunnel named {name}")
        if action == "remove":
            del items[name]
        elif action in ("start", "stop", "restart"):
            t["on"] = action != "stop"
            if action != "stop":
                t["gen"] = max(int(time.time()), t["gen"] + 1)
        else:
            die("unknown action")
        save("tunnels.json", items)


def proxy_login(spec):
    """The user and password of a DNS SOCKS tunnel. Never printed by the background service."""
    info = load("dns.json")
    if spec.startswith("dns/") and spec.endswith("-socks") and info:
        return f"user {info['user']}, password {info['password']}"
    return None


def describe(t):
    if "listen" in t:
        return "SOCKS5 " + t["listen"]
    return ",".join(f"{a.rsplit(':', 1)[1]}={b}" for a, b in t["maps"]) + f" (tunnel port {t['port']})"


def log_path(name):
    os.makedirs(os.path.join(data_dir(), "logs"), mode=0o700, exist_ok=True)
    return os.path.join(data_dir(), "logs", name + ".log")


def log_tail(name, lines=60):
    t = tunnels().get(name) or die(f"no tunnel named {name}")
    try:
        with open(log_path(name), "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 16000))
            text = f.read().decode(errors="replace")
    except FileNotFoundError:
        return ""
    for secret in (t.get("secret"), (load("dns.json") or {}).get("password")):
        if secret:
            text = text.replace(secret, "***")
    return "\n".join(re.sub(r"\x1b\[[0-9;]*m", "", text).splitlines()[-lines:])


def cmd_run(args):
    """One tunnel, in the foreground. It ends when its core ends, and is then started again."""
    t = tunnels().get(args.name) or die(f"no tunnel named {args.name}")
    log = log_path(args.name)
    os.close(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
    if "listen" in t:
        info = load("dns.json") or die("run a DNS connection test first")
        tunnel = DnsTunnel(t["spec"], info, t["listen"], resolvers(), log)
    else:
        server, _ = configs(t["spec"], config()["host"], t["port"], t["secret"], t["maps"])
        tunnel = Tunnel(t["spec"], server, log)
    try:
        while tunnel.alive() if "listen" in t else tunnel.proc.poll() is None:
            if "listen" in t:
                tunnel.step()
            time.sleep(2)
    finally:
        tunnel.stop()
    sys.exit(1)


UNIT = """[Unit]
Description={description}
After=network-online.target

[Service]
ExecStart={python} {script} {command}
Environment=BPRW_DATA={data}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


def install_service():
    """The daemon's unit and the template of the tunnel units. Returns False without systemd."""
    if not has_systemd():
        return False
    for unit, description, command in (("bprw.service", "Backpack-Railway panel", "daemon"),
                                       ("bprw-tunnel@.service", "Backpack-Railway tunnel %i", "run %i")):
        with open("/etc/systemd/system/" + unit, "w") as f:
            f.write(UNIT.format(description=description, python=sys.executable, command=command,
                                script=os.path.realpath(__file__), data=data_dir()))
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "bprw"], check=True, capture_output=True)
    subprocess.run(["systemctl", "restart", "bprw"], check=True)
    return True


class Runner:
    """Keeps the tunnel processes as tunnels.json says."""

    def __init__(self):
        self.gen, self.children, self.systemd = {}, {}, has_systemd()

    def running(self, name):
        if self.systemd:
            return service("is-active", f"bprw-tunnel@{name}")
        return name in self.children and self.children[name].poll() is None

    def stop(self, name):
        if self.systemd:
            service("stop", f"bprw-tunnel@{name}")
            service("disable", f"bprw-tunnel@{name}")
        elif name in self.children:
            child = self.children.pop(name)
            child.terminate()
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()
        self.gen.pop(name, None)

    def reconcile(self):
        items = tunnels()
        for name in list(self.gen):
            if name not in items or not items[name]["on"]:
                self.stop(name)
        for name, t in items.items():
            if not t["on"]:
                if self.systemd and name not in self.gen and self.running(name):
                    self.stop(name)
                continue
            alive = self.running(name)
            if self.gen.get(name) == t["gen"] and (alive or self.systemd):
                continue
            if self.systemd:
                service("enable", f"bprw-tunnel@{name}")
                if not (alive and name not in self.gen):   # leave it running over a panel restart
                    service("restart", f"bprw-tunnel@{name}")
            else:
                if alive:
                    self.stop(name)
                self.children[name] = subprocess.Popen(
                    [sys.executable, os.path.realpath(__file__), "run", name], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "BPRW_DATA": data_dir()})
            self.gen[name] = t["gen"]

    def close(self):
        if not self.systemd:
            for name in list(self.children):
                self.stop(name)


def wanted_by_foreign(cfg):
    out = []
    for name, t in tunnels().items():
        if t["on"] and "listen" not in t:
            _, client = configs(t["spec"], cfg["host"], t["port"], t["secret"], t["maps"])
            out.append({"name": name, "spec": t["spec"], "config": client})
    return out


class Daemon:
    def __init__(self):
        self.ctl = Controller(config())
        self.agent, self.seen, self.status, self.runner = None, 0, {}, Runner()
        self.wake = threading.Event()
        self.test = {"running": False, "log": [], "results": load("results.json") or []}

    def progress(self, line):
        self.test["log"] = (self.test["log"] + [line])[-200:]

    def current_agent(self, wait=120):
        end = time.time() + wait
        while time.time() < end:
            if self.agent:
                try:
                    self.agent.call(cmd="ping")
                    return self.agent
                except (OSError, ValueError, RuntimeError):
                    self.agent = None
            time.sleep(1)
        raise RuntimeError("the foreign server is not connected")

    def start_test(self, specs):
        with STORE:
            if self.test["running"]:
                die("a test is already running")
            specs = select(",".join(specs)) if specs else select(None)
            self.test = {"running": True, "log": [], "results": []}

        def work():
            try:
                ensure_cores({s.split("/")[0] for s in specs})
                run_tests(config(), specs, self.current_agent, 4 * MB, self.test["results"], self.progress)
                self.progress(f"Best: {best(self.test['results']) or 'none worked'}")
            except (Exception, SystemExit) as e:
                self.progress(str(e))
            finally:
                self.test["running"] = False

        threading.Thread(target=work, daemon=True).start()

    def loop(self):
        sent, asked = None, 0
        while True:
            try:
                new = self.ctl.agent(timeout=1)
                if self.agent:
                    self.agent.close()
                self.agent, sent = new, None
                say("foreign server connected")
            except queue.Empty:
                pass
            try:
                self.runner.reconcile()
                if self.agent:
                    wanted = wanted_by_foreign(config())
                    if wanted != sent or time.time() - asked > 10:
                        self.status = self.agent.call(cmd="sync", tunnels=wanted)["running"]
                        sent, asked, self.seen = wanted, time.time(), time.time()
            except (OSError, ValueError, RuntimeError, KeyError) as e:
                say(f"foreign server: {e}")
                if self.agent:
                    self.agent.close()
                self.agent, self.status = None, {}
            except SystemExit as e:
                say(str(e))


def cmd_daemon(_):
    daemon = None
    try:
        daemon = Daemon()
        start_panel(daemon)
        daemon.loop()
    finally:
        if daemon:
            daemon.runner.close()


def cmd_apply(args):
    name = add_tunnel(args.spec, args.ports, args.listen)
    say(f"Saved: {name}  {describe(tunnels()[name])}")
    if proxy_login(args.spec):
        say("Proxy login: " + proxy_login(args.spec))
    if install_service():
        say(f"It runs as bprw-tunnel@{name} (journalctl -u bprw-tunnel@{name}).")
    else:
        say("No systemd here: run 'bprw daemon' and keep it running.")


def cmd_panel(args):
    cfg = config()
    panel = panel_settings()
    if args.port:
        if not 0 < args.port < 65536:
            die("bad port")
        panel["port"] = args.port
    if args.password:
        if len(args.password) < 8:
            die("the password needs 8 characters or more")
        panel["password"] = args.password
    save("panel.json", panel)
    ran = install_service()
    say(f"\nPanel:    https://{cfg['host']}:{panel['port']}/{panel['path']}/")
    say(f"Password: {panel['password']}")
    say("The certificate is this server's own, so the browser warns once.")
    say(f"Open TCP {panel['port']} (panel), {cfg['port']} (control), {cfg['tunnel_port']} and {FIRST_PORT}+ (tunnels, TCP+UDP).")
    if not ran:
        say("\nNo systemd here: run 'bprw daemon' and keep it running.")


# --- the web panel -----------------------------------------------------------------------------
def panel_settings():
    panel = load("panel.json")
    if not panel:
        panel = {"port": 7788, "password": secrets.token_urlsafe(12), "path": secrets.token_urlsafe(12)}
        save("panel.json", panel)
    return panel


def panel_state(daemon):
    cfg, items = config(), tunnels()
    foreign = bool(daemon.agent)
    return {
        "host": cfg["host"], "link": make_link(cfg), "foreign": foreign,
        "cores": enabled_cores(), "all_cores": list(CORES), "names": NAMES,
        "installed": [c for c in CORES if c == "dns" or has_binary(c)],
        "families": [[c, f] for c, f in FAMILIES if c in enabled_cores()],
        "resolvers": ",".join(cfg.get("resolvers") or []),
        "tunnels": [{"name": n, "spec": t["spec"], "on": t["on"], "info": describe(t), "dns": "listen" in t,
                     "login": proxy_login(t["spec"]),
                     "running": daemon.runner.running(n),
                     "foreign": daemon.status.get(n) if foreign and "listen" not in t else None}
                    for n, t in items.items()],
        "test": {"running": daemon.test["running"], "log": daemon.test["log"],
                 "results": daemon.test["results"], "best": best(daemon.test["results"])},
    }


def panel_action(daemon, path, body):
    if path == "tunnel":
        if body.get("action") == "add":
            add_tunnel(str(body.get("spec")), body.get("ports"), body.get("listen"))
        else:
            change_tunnel(str(body.get("name")), body.get("action"))
    elif path == "test":
        daemon.start_test([str(x) for x in body.get("specs") or []])
    elif path == "settings":
        with STORE:
            cfg = config()
            cores = parse_cores(body.get("cores") or [])
            if any(t["spec"].split("/")[0] not in cores for t in tunnels().values()):
                die("remove the tunnels of a core before you disable it")
            text = str(body.get("resolvers") or "").strip()
            cfg["cores"], cfg["resolvers"] = cores, parse_resolvers(text) if text else None
            save("iran.json", cfg)
        ensure_cores(cores)
    else:
        die("unknown request")


def start_panel(daemon):
    panel = panel_settings()
    base = f"/{panel['path']}/"
    sessions, failures = {}, {}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "web", "", 30

        def log_message(self, *args):
            pass

        def send(self, code, body=b"", kind="application/json", cookie=None):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            for key, value in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                               ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                               ("Referrer-Policy", "no-referrer"),
                               ("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; "
                                "style-src 'unsafe-inline'; frame-ancestors 'none'")):
                self.send_header(key, value)
            if cookie:
                self.send_header("Set-Cookie", f"s={cookie}; Path={base}; HttpOnly; Secure; SameSite=Strict")
            self.end_headers()
            self.wfile.write(body)

        def logged_in(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                key, _, value = part.strip().partition("=")
                if key == "s" and sessions.get(value, 0) > time.time():
                    return True
            return False

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            if not url.path.startswith(base):
                return self.send(404)
            page = url.path[len(base):]
            if page == "":
                return self.send(200, PANEL_HTML.encode(), "text/html; charset=utf-8")
            if not self.logged_in():
                return self.send(401, {"error": "login"})
            try:
                if page == "api/state":
                    return self.send(200, panel_state(daemon))
                if page == "api/links":
                    out = []
                    for _, title, text in links():
                        try:
                            svg = qr_svg(text)
                        except ValueError:
                            svg = ""
                        out.append({"title": title, "text": text, "svg": svg})
                    return self.send(200, {"links": out})
                if page == "api/logs":
                    name = urllib.parse.parse_qs(url.query).get("name", [""])[0]
                    return self.send(200, {"log": log_tail(name)})
            except (Exception, SystemExit) as e:
                return self.send(400, {"error": str(e).replace("error: ", "")})
            self.send(404)

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 <= length <= 65536:
                    return self.send(413)
                data = self.rfile.read(length)   # read first: closing on unread data resets the connection
                if not path.startswith(base + "api/") or self.headers.get("X-Bprw") != "1":
                    return self.send(404)
                body = json.loads(data or b"{}")
                page = path[len(base) + 4:]
                if page == "login":
                    ip = self.client_address[0]
                    count, since = failures.get(ip, (0, 0))
                    if count >= 5 and time.time() - since < 300:
                        return self.send(429, {"error": "too many tries, wait five minutes"})
                    if not hmac.compare_digest(str(body.get("password", "")).encode(), panel["password"].encode()):
                        failures[ip] = (count + 1 if time.time() - since < 300 else 1, time.time())
                        time.sleep(1)
                        return self.send(403, {"error": "wrong password"})
                    failures.pop(ip, None)
                    token = secrets.token_urlsafe(32)
                    sessions[token] = time.time() + 12 * 3600
                    return self.send(200, {}, cookie=token)
                if not self.logged_in():
                    return self.send(401, {"error": "login"})
                panel_action(daemon, page, body)
                self.send(200, {})
            except (Exception, SystemExit) as e:
                self.send(400, {"error": str(e).replace("error: ", "")})

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate())

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def finish_request(self, request, address):   # the TLS handshake runs in the request's thread
            try:
                request.settimeout(30)
                with context.wrap_socket(request, server_side=True) as tls:
                    Handler(tls, address, self)
            except OSError:
                pass

    server = Server(("0.0.0.0", panel["port"]), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    say(f"web panel on port {panel['port']}")
    return server


PANEL_HTML = """<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>bprw</title>
<style>
:root{--bg:#f4f6f8;--card:#fff;--fg:#16202a;--mute:#6b7785;--line:#dde3ea;--accent:#0f766e;--bad:#b42318;--ok:#067647}
@media(prefers-color-scheme:dark){:root{--bg:#0f151b;--card:#18212a;--fg:#e6edf3;--mute:#8b98a5;--line:#2a3641;--accent:#2dd4bf;--bad:#f97066;--ok:#47cd89}}
*{box-sizing:border-box}body{margin:0;font:15px/1.7 system-ui,Tahoma,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:760px;margin:auto;padding:12px}section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin:0 0 12px}
h1{font-size:18px;margin:6px 0 12px}h2{font-size:15px;margin:0 0 8px}
button,input,select,textarea{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 10px;max-width:100%}
button{cursor:pointer}button.main{background:var(--accent);border-color:var(--accent);color:var(--card)}button:disabled{opacity:.5}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.grow{flex:1;min-width:140px}
.item{border-top:1px solid var(--line);padding:8px 0}.mute{color:var(--mute);font-size:13px}.ok{color:var(--ok)}.bad{color:var(--bad)}
pre,.ltr{direction:ltr;text-align:left;unicode-bidi:isolate}pre{background:var(--bg);border-radius:8px;padding:8px;overflow:auto;max-height:260px;font-size:12px;white-space:pre-wrap}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-top:1px solid var(--line);padding:4px;text-align:start}
label{display:inline-flex;gap:4px;align-items:center;margin-inline-end:10px}[hidden]{display:none!important}
.word{word-break:break-all}.qr{max-width:280px;background:#fff;border-radius:8px}.qr svg{display:block;width:100%;height:auto}
details{margin-left:6px}#tree details>*:not(summary){margin-left:14px;border-left:1px solid var(--line);padding-left:8px}summary{cursor:pointer;padding:3px 0}
.leaf{display:block;border:0;border-radius:6px;padding:3px 8px;text-align:left}.leaf.sel{background:var(--accent);color:var(--card)}
</style></head><body><main>
<h1>Backpack-Railway</h1>
<section id="login"><div class="row"><input id="pw" type="password" class="grow" placeholder="رمز پنل"><button class="main" id="enter">ورود</button></div></section>
<div id="app" hidden>
<section><div id="server"></div><div class="row"><button id="showlink">لینک‌ها و QR</button></div><div id="links" hidden></div></section>
<section><h2>تونل‌ها</h2><div id="tunnels"></div></section>
<section><h2>ساخت تونل</h2><div id="tree" class="ltr"></div>
<div class="row"><b id="picked" class="ltr mute">-</b><input id="ports" class="grow ltr" placeholder="443,8443=2053"><button class="main" id="add">بساز</button></div>
<div class="mute" id="hint"></div></section>
<section><h2>تست اتصال</h2><div id="specs"></div>
<div class="row"><button class="main" id="test">تست انتخابی‌ها</button><button id="all">همه/هیچ</button></div>
<table id="results"></table><pre id="testlog" hidden></pre></section>
<section><h2>تنظیمات</h2><div id="cores"></div>
<div class="row"><input id="resolvers" class="grow ltr" placeholder="DNS resolvers (خالی = خودکار)"><button id="save">ذخیره</button></div>
<div class="mute">هستهٔ خاموش نه روی ایران نصب می‌شود و نه در ایمیج سرور خارج ساخته می‌شود. بعد از تغییر هسته‌ها، لینک جدید را در BPRW_LINK بگذار و سرور خارج را دوباره دیپلوی کن.</div></section>
<section><h2>متغیرهای سرور خارج</h2>
<div class="mute">هر فیلدی را که لازم دارید پر کنید و «بساز» را بزنید. فیلد خالی در خروجی نمی‌آید. چیزی ذخیره یا ارسال نمی‌شود؛ متن را خودتان در Railway یا Fly بگذارید.</div>
<div id="vars"></div>
<div class="row"><select id="varfmt"><option value="railway">Railway (Raw Editor)</option><option value="script">Fly: اسکریپت دیپلوی</option><option value="fly">Fly: دستور secrets و fly.toml</option></select><button class="main" id="mkvars">بساز</button><button id="copyvars" hidden>کپی</button></div>
<div id="varwarn" class="bad"></div><pre id="varout" class="word" hidden></pre></section>
</div></main>
<script>
const $=id=>document.getElementById(id), el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e};
let state=null, drawn="", openLog=null, picked=null;
async function api(path,body){
  const r=await fetch("api/"+path,body?{method:"POST",headers:{"X-Bprw":"1","Content-Type":"application/json"},body:JSON.stringify(body)}:{});
  const data=await r.json().catch(()=>({}));
  if(r.status===401){$("login").hidden=false;$("app").hidden=true}
  if(!r.ok)throw new Error(data.error||r.status);
  return data;
}
async function act(path,body){try{await api(path,body)}catch(e){alert(e.message)}await refresh()}
function button(text,fn){const b=el("button",text);b.onclick=fn;return b}
function pick(core,method,b){
  picked={core,spec:core+"/"+method};
  for(const x of document.querySelectorAll(".leaf"))x.classList.toggle("sel",x===b);
  $("picked").textContent=picked.spec;
  const dns=core==="dns";
  $("ports").placeholder=dns?"127.0.0.1:1080":"443,8443=2053";
  $("hint").textContent=dns?"تونل DNS یک پراکسی SOCKS5 می‌دهد. اول یک تست DNS اجرا کن.":"پورت‌های ایران که به سرور خارج فوروارد می‌شوند.";
}
function branch(title,nodes){const d=el("details"),box=el("div");box.append(...nodes);d.append(el("summary",title),box);return d}
function tree(){
  picked=null; $("picked").textContent="-"; $("hint").textContent="از درخت یک متد را انتخاب کن.";
  $("tree").replaceChildren(...state.families.map(([c,fams])=>branch(state.names[c],fams.map(([f,ms])=>branch(f,ms.map(m=>{
    const b=el("button",m,"leaf");b.onclick=()=>pick(c,m,b);return b}))))));
}
async function showLinks(){
  const box=$("links"); box.hidden=!box.hidden; if(box.hidden)return;
  try{const d=await api("links");
    box.replaceChildren(...d.links.map(l=>{const q=el("div","","qr");q.innerHTML=l.svg;
      const copy=button("کپی",()=>navigator.clipboard.writeText(l.text));
      return branch(l.title,[q,el("pre",l.text,"word"),copy])}));
    if(box.firstChild)box.firstChild.open=true;
  }catch(e){alert(e.message)}
}
// [name, Persian help, kind or choices]; kinds: "" text, "pw" hidden, "area" several lines
const YN=["yes","no"], TF=["true","false"], VARS=[
 ["تونل‌ها",[["BPRW_LINK","لینک bprw (خالی = لینک همین سرور)","pw"],["TUNNEL_LINK","لینک Setup بک‌پک","pw"],["TEST_LINK","لینک تست اتصال بک‌پک","pw"],["EZTUNNEL_CODE","کد ezt1- ؛ off خاموش می‌کند","pw"],["CTUNNEL_LINK","لینک ctunnel:// ؛ off خاموش می‌کند","pw"],["CTUNNEL_TEST_LINK","لینک ctunnel-test://","pw"]]],
 ["پنل بک‌پک",[["PANEL_PASSWORD","۸ تا ۱۲۸ کاراکتر","pw"],["PANEL_PORT","پیش‌فرض 7777",""],["BACKPACK_WEBUI","پنل وب بک‌پک",TF],["BACKPACK_MONITOR","نگهبان و ربات تلگرام",TF]]],
 ["Xray و Rebecca",[["XRAY_PANEL","پیش‌فرض sanaei",["sanaei","rebecca"]],["REBECCA_NODE_BUNDLE","کل Node install bundle","area"],["REBECCA_NODE_PORT","پیش‌فرض 62050",""],["REBECCA_NODE_PUBLIC","اتصال مستقیم بدون تونل",TF],["REBECCA_NODE_TO_MASTER","چاپ گواهی نود در لاگ",TF],["REBECCA_CONTROL_BOOTSTRAP","کل فایل bootstrap","area"]]],
 ["SlipGate و MasterDNS (فقط Fly)",[["SLIPGATE","روشن یا خاموش",YN],["SLIPGATE_DOMAIN","دامنه",""],["SLIPGATE_USER","پیش‌فرض user1",""],["SLIPGATE_PASSWORD","۸ تا ۶۴ کاراکتر","pw"],["SLIPGATE_DISABLE","مثلا soar-direct,naive",""],["SLIPGATE_NAIVE_DOMAIN","دامنهٔ NaiveProxy",""],["MASTERDNS","پیش‌فرض yes",YN],["MASTERDNS_DOMAIN","پیش‌فرض m.دامنه",""],["MASTERDNS_ENCRYPTION","۲ = ChaCha20",["2","3","4","5"]],["MASTERDNS_CONFIG","خط‌های KEY = value","area"]]],
 ["GooseRelayVPN",[["GOOSE","سرور روی پورت 9443",YN]]],
 ["بیلد: هسته‌ها",[["WITH_EZTUNNEL","خالی = طبق هسته‌های همین پنل",YN],["WITH_CTUNNEL","خالی = طبق هسته‌های همین پنل",YN],["WITH_DNS","خالی = طبق هسته‌های همین پنل",YN],["WITH_SLIPGATE","خالی = طبق SLIPGATE",YN],["WITH_GOOSE","خالی = طبق GOOSE",YN],["WITH_REBECCA","خالی = طبق XRAY_PANEL",YN]]],
 ["بیلد: نسخه‌ها (پیشرفته؛ VERSION و COMMIT را با هم عوض کنید)",[["REBECCA_NODE_VERSION","پیش‌فرض latest",""],...["MASTERDNS","SOAR","GOOSE","CTUNNEL","EZTUNNEL"].flatMap(n=>[[n+"_VERSION","",""],[n+"_COMMIT","",""]]),["SLIPSTREAM_COMMIT","",""],["NOIZDNS_COMMIT","",""],["DNSTT_COMMIT","",""]]],
 ["Fly: فقط برای اسکریپت دیپلوی",[["FLY_APP_NAME","نام اپ",""],["FLY_REGION","پیش‌فرض fra",""],["FLY_ORG","پیش‌فرض personal",""],["FLY_VM_MEMORY","مگابایت",["256","512","1024","2048"]]]]];
const BUILD=/^(WITH_|REBECCA_NODE_VERSION$)|_(VERSION|COMMIT)$/, fields={};
const sh=v=>"'"+v.replaceAll("'","'\\\\''")+"'";
function varForm(){
  $("vars").replaceChildren(...VARS.map(([title,list])=>branch(title,list.map(([name,help,kind])=>{
    const box=el("div","","item");let i;
    if(Array.isArray(kind)){i=el("select");for(const v of ["",...kind]){const o=el("option",v||"—");o.value=v;i.append(o)}}
    else if(kind==="area"){i=el("textarea");i.rows=3}
    else{i=el("input");if(kind==="pw")i.type="password"}
    i.className="ltr";i.style.width="100%";i.autocomplete="new-password";fields[name]=i;
    box.append(el("b",name,"ltr"),el("div",help,"mute"),i);return box}))));
}
function varValues(){
  const out={};
  for(const [name,i] of Object.entries(fields)){
    let v=i.value.replaceAll("\\r","").trim();
    // one line is safer to paste; the container reads either form
    if(name.startsWith("REBECCA_"))v=v.replaceAll("\\n"," ");
    if(v)out[name]=v;
  }
  if(!out.BPRW_LINK&&!out.TUNNEL_LINK&&state.link)out.BPRW_LINK=state.link;
  if(out.BPRW_LINK&&out.BPRW_LINK!=="off")for(const [name,core] of [["WITH_EZTUNNEL","eztunnel"],["WITH_CTUNNEL","ctunnel"],["WITH_DNS","dns"]])
    if(!out[name])out[name]=state.cores.includes(core)?"yes":"no";
  if(out.EZTUNNEL_CODE&&out.EZTUNNEL_CODE!=="off")out.WITH_EZTUNNEL="yes";
  if(out.CTUNNEL_LINK&&out.CTUNNEL_LINK!=="off"||out.CTUNNEL_TEST_LINK)out.WITH_CTUNNEL="yes";
  if(out.SLIPGATE==="yes"||out.SLIPGATE_DOMAIN&&out.SLIPGATE!=="no")out.WITH_SLIPGATE="yes";
  if(out.GOOSE==="yes")out.WITH_GOOSE="yes";
  if(out.XRAY_PANEL==="rebecca")out.WITH_REBECCA="yes";
  return out;
}
function makeVars(){
  const fmt=$("varfmt").value, all=Object.entries(varValues()), warn=[];
  const names=new Set(all.map(([n])=>n)), run=all.filter(([n])=>!BUILD.test(n)&&!n.startsWith("FLY_")), build=all.filter(([n])=>BUILD.test(n));
  let text="";
  if(fmt==="railway"){
    text=all.filter(([n])=>!n.startsWith("FLY_")).map(([n,v])=>{
      if(!/[\\s"'#$\\\\]/.test(v))return n+"="+v;
      const q=!v.includes("'")?"'":'"';
      if(q==='"'&&v.includes('"'))warn.push(n+" هر دو نوع نقل‌قول را دارد؛ بعد از چسباندن، مقدارش را بررسی کنید.");
      return n+"="+q+v+q}).join("\\n");
    if([...names].some(n=>n.startsWith("SLIPGATE")||n.startsWith("MASTERDNS")))warn.push("SlipGate فقط روی Fly کار می‌کند.");
    if([...names].some(n=>n.startsWith("FLY_")))warn.push("متغیرهای FLY_ در این قالب نمی‌آیند.");
  }else if(fmt==="script"){
    text=all.filter(([n])=>!BUILD.test(n)).map(([n,v])=>"export "+n+"="+sh(v)).join("\\n")+"\\nbash deploy/fly-deploy.sh";
    if(build.some(([n])=>!n.startsWith("WITH_")))warn.push("اسکریپت دیپلوی نسخه‌ها را نمی‌فرستد؛ آن‌ها را با قالب fly.toml بگذارید.");
    if(build.some(([n])=>n.startsWith("WITH_")))warn.push("اسکریپت خودش از روی متغیرها تعیین می‌کند چه چیزی بیلد شود.");
  }else{
    if(run.length)text="fly secrets set "+run.map(([n,v])=>n+"="+sh(v)).join(" \\\\\\n  ")+"\\n";
    if(build.length)text+="\\n# fly.toml -> [build]\\n  [build.args]\\n"+build.map(([n,v])=>"    "+n+" = "+JSON.stringify(v)).join("\\n");
    if(["SLIPGATE","SLIPGATE_DOMAIN","GOOSE","PANEL_PORT","REBECCA_NODE_PUBLIC"].some(n=>names.has(n)))warn.push("برای SlipGate، Goose، تغییر پورت یا نود عمومی باید پورت‌ها هم باز شوند: از قالب «اسکریپت دیپلوی» استفاده کنید.");
    if([...names].some(n=>n.startsWith("FLY_")))warn.push("متغیرهای FLY_ در این قالب نمی‌آیند.");
  }
  $("varout").textContent=text;$("varout").hidden=$("copyvars").hidden=!text;
  $("varwarn").textContent=warn.join(" ");
}
function setup(){
  const key=JSON.stringify([state.cores,state.families]);
  if(key===drawn)return; drawn=key;
  tree();
  $("specs").replaceChildren(...state.families.map(([c,fams])=>{const box=el("div","","item ltr");box.append(el("b",state.names[c]),el("br"));
    for(const [,ms] of fams)for(const m of ms){const l=el("label"),i=el("input");i.type="checkbox";i.value=c+"/"+m;l.append(i,m);box.append(l)}return box}));
  $("cores").replaceChildren(...state.all_cores.map(c=>{const l=el("label"),i=el("input");i.type="checkbox";i.value=c;i.checked=state.cores.includes(c);l.append(i,state.names[c]);return l}));
  $("resolvers").value=state.resolvers;
}
function draw(){
  setup();
  $("server").replaceChildren(el("span","سرور ایران: "),el("b",state.host,"ltr"),el("div",state.foreign?"سرور خارج وصل است":"سرور خارج وصل نیست",state.foreign?"ok":"bad"));
  $("tunnels").replaceChildren(...(state.tunnels.length?state.tunnels.map(t=>{
    const box=el("div","","item"),head=el("div","","row");
    let status=!t.on?"خاموش":t.running?"روشن":"در حال اجرا نیست";
    if(t.on&&t.foreign===false)status+=" / سمت خارج اجرا نیست";
    head.append(el("b",t.name,"ltr grow"),el("span",status,t.on&&t.running&&t.foreign!==false?"ok":"bad"));
    const row=el("div","","row");
    row.append(button(t.on?"توقف":"شروع",()=>act("tunnel",{action:t.on?"stop":"start",name:t.name})),
      button("ری‌استارت",()=>act("tunnel",{action:"restart",name:t.name})),
      button("لاگ",()=>{openLog=openLog===t.name?null:t.name;refresh()}),
      button("حذف",()=>confirm("حذف "+t.name+"؟")&&act("tunnel",{action:"remove",name:t.name})));
    box.append(head,el("div",t.info,"mute ltr"));
  if(t.login)box.append(el("div",t.login,"mute ltr"));
  box.append(row);
    if(openLog===t.name){const pre=el("pre","…");box.append(pre);api("logs?name="+encodeURIComponent(t.name)).then(d=>pre.textContent=d.log||"-").catch(()=>{})}
    return box}):[el("div","هنوز تونلی ساخته نشده.","mute")]));
  const test=state.test; $("test").disabled=test.running;
  $("testlog").hidden=!test.log.length; $("testlog").textContent=test.log.slice(-8).join("\\n");
  const rows=test.results.map(r=>{const tr=el("tr");
    tr.append(el("td",r.spec+(r.spec===test.best?" ★":""),"ltr"),el("td",r.ok?"OK":"FAIL",r.ok?"ok":"bad"),
      el("td",r.ok?r.ms+" ms":r.why,"ltr"),el("td",r.ok?r.down+" / "+r.up+" Mbit":"","ltr"));return tr});
  if(rows.length){const h=el("tr");for(const t of ["تونل","نتیجه","پینگ","دانلود / آپلود"])h.append(el("th",t));rows.unshift(h)}
  $("results").replaceChildren(...rows);
}
async function refresh(){try{state=await api("state");$("login").hidden=true;$("app").hidden=false;draw()}catch(e){}}
varForm();
$("mkvars").onclick=makeVars;
$("copyvars").onclick=()=>navigator.clipboard.writeText($("varout").textContent);
$("enter").onclick=async()=>{try{await api("login",{password:$("pw").value});$("pw").value="";await refresh()}catch(e){alert(e.message)}};
$("pw").onkeydown=e=>{if(e.key==="Enter")$("enter").click()};
$("showlink").onclick=showLinks;
$("add").onclick=()=>{if(!picked)return alert("اول یک متد را از درخت انتخاب کن.");const v=$("ports").value.trim();
  act("tunnel",{action:"add",spec:picked.spec,...(picked.core==="dns"?{listen:v}:{ports:v})})};
$("all").onclick=()=>{const boxes=[...$("specs").querySelectorAll("input")],on=boxes.some(b=>!b.checked);boxes.forEach(b=>b.checked=on)};
$("test").onclick=()=>{const specs=[...$("specs").querySelectorAll("input:checked")].map(b=>b.value);
  if(!specs.length)return alert("حداقل یک تونل را انتخاب کن.");act("test",{specs})};
$("save").onclick=()=>{drawn="";act("settings",{cores:[...$("cores").querySelectorAll("input:checked")].map(i=>i.value),resolvers:$("resolvers").value})};
refresh();setInterval(()=>{if(!$("app").hidden)refresh()},4000);
</script></body></html>
"""


# --- foreign side ------------------------------------------------------------------------------
def cmd_agent(args):
    text = (args.link or os.environ.get("BPRW_LINK", "")).strip()
    try:
        if text.lower() in ("", "no", "off", "false", "0"):
            sys.exit("BPRW_LINK is not set - no bprw agent.")
        link = parse_link(text)
    except SystemExit as e:
        say(f"[bprw] {e}")
        sys.exit(3)   # trying again would not help: supervisord leaves it stopped
    running, wanted = {}, load("agent.json")
    if not wanted or wanted.get("f") != link["f"] or "tunnels" not in wanted:
        wanted = {"f": link["f"], "tunnels": []}   # none yet, or state of another Iran server
    target = serve_target()

    def stop(name):
        if name in running:
            running.pop(name)[0].stop()

    def start(name, spec, conf):
        stop(name)
        running[name] = (Tunnel(spec, conf), spec, conf)

    def revive():
        for name, (t, spec, conf) in list(running.items()):
            if name != "test" and t.proc.poll() is not None:
                say(f"[bprw] {name[2:]} stopped, starting it again")
                start(name, spec, conf)

    def sync(items):
        want = {"t:" + str(t["name"]): (t["spec"], t["config"]) for t in items}
        for name in list(running):
            if name != "test" and want.get(name) != running[name][1:]:
                stop(name)
                say(f"[bprw] {name[2:]} stopped")
        errors = {}
        for name, (spec, conf) in want.items():
            if name not in running:
                try:
                    start(name, spec, conf)
                    say(f"[bprw] {name[2:]} started ({spec})")
                except (Exception, SystemExit) as e:
                    errors[name] = str(e)
                    say(f"[bprw] {name[2:]}: {e}")
        if items != wanted["tunnels"]:
            wanted["tunnels"] = items
            save("agent.json", wanted)
        return {n[2:]: n in running and running[n][0].proc.poll() is None for n in want}

    sync(list(wanted["tunnels"]))   # they keep working while the Iran control port cannot be reached
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # pinned below instead
    said = False
    while True:
        ch = None
        try:
            sock = ctx.wrap_socket(socket.create_connection((link["h"], link["p"]), 15))
            ch = Channel(sock)
            if hashlib.sha256(sock.getpeercert(True)).hexdigest() != link["f"]:
                raise ConnectionError("certificate does not match the link")
            ch.send(token=link["t"])
            sock.settimeout(5)
            say("[bprw] connected to the Iran server")
            said = False
            buf = b""
            while True:
                try:
                    data = sock.recv(65536)
                except (TimeoutError, socket.timeout):
                    revive()
                    continue
                if not data:
                    raise ConnectionError("closed")
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    msg, reply = json.loads(line), {}
                    try:
                        cmd = msg["cmd"]
                        if cmd == "target":
                            reply["port"] = target
                        elif cmd == "start":
                            start("test", msg["spec"], msg["config"])
                            say("[bprw] testing " + msg["spec"])
                        elif cmd == "stop":
                            stop("test")
                        elif cmd == "sync":
                            reply["running"] = sync(msg["tunnels"])
                        elif cmd == "dns":
                            reply["info"] = dns_info()
                        elif cmd == "file":
                            reply["data"] = client_chunk(msg["name"], msg["offset"])
                        elif cmd != "ping":
                            reply["error"] = "unknown command"
                    except (Exception, SystemExit) as e:
                        reply["error"] = str(e)
                    ch.send(**reply)
                revive()
        except (OSError, ValueError) as e:
            if not said:
                say(f"[bprw] waiting for the Iran server ({type(e).__name__})")
                said = True
        finally:
            stop("test")
            if ch:
                ch.close()
        revive()
        time.sleep(3)


# --- install and menu --------------------------------------------------------------------------
def fetch(base, asset, member, dest):
    say(f"downloading {asset}")
    sums = urllib.request.urlopen(base + "/SHA256SUMS", timeout=60).read().decode()
    want = next((l.split()[0] for l in sums.splitlines() if l.split()[-1:] and l.split()[-1].lstrip("*") == asset), None)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, asset)
        urllib.request.urlretrieve(base + "/" + asset, path)
        with open(path, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != want:
                die("checksum mismatch for " + asset)
        if member is None:   # the asset is the program itself
            shutil.copyfile(path, dest + ".tmp")
            os.chmod(dest + ".tmp", 0o755)
            os.replace(dest + ".tmp", dest)
            return
        with tarfile.open(path) as t:
            entry = next(m for m in t.getmembers() if m.isfile() and os.path.basename(m.name) == member)
            with t.extractfile(entry) as src, open(dest + ".tmp", "wb") as out:
                shutil.copyfileobj(src, out)
    os.chmod(dest + ".tmp", 0o755)
    os.replace(dest + ".tmp", dest)


def cmd_install(args):
    chosen = getattr(args, "cores", None)
    if chosen:
        with STORE:
            cfg = config(need_host=False)
            cfg["cores"] = parse_cores(chosen.replace(" ", "").split(","))
            save("iran.json", cfg)
    cores = enabled_cores()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine()) or die("unsupported CPU")
    ez_arch = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
    bin_dir = os.path.join(data_dir(), "bin")
    os.makedirs(bin_dir, exist_ok=True)
    if "backpack" in cores:
        fetch("https://github.com/AminMGMT/BackPack/releases/latest/download", f"backpack_linux_{arch}.tar.gz",
              "backpack", os.path.join(bin_dir, "backpack"))
    if "eztunnel" in cores:
        fetch(f"https://github.com/B3hnamR/EZTunnel/releases/download/{EZ_VERSION}", f"eztunnel-linux-{ez_arch}.tar.gz",
              "eztunnel", os.path.join(bin_dir, "eztunnel"))
    if "ctunnel" in cores:
        fetch(f"https://github.com/CIAUB/C-Tunnel/releases/download/{CT_VERSION}", f"ctunnel-engine-linux-{arch}",
              None, os.path.join(bin_dir, "ctunnel-engine"))
    if "dns" in cores:
        say("The DNS clients are copied from the foreign server at the first DNS test.")
    if ROOT:
        here, there = os.path.realpath(__file__), "/usr/local/bin/bprw"
        if here != there:
            shutil.copyfile(here, there)
            os.chmod(there, 0o755)
    say("Installed: " + ", ".join(cores))


def cmd_link(args):
    manual = (load("iran.json") or {}).get("manual")
    host = args.host or (None if manual else detect_ip())   # the address may have changed
    cfg = config(host, args.port, args.tunnel_port)
    if args.host:
        save("iran.json", {**cfg, "manual": True})
    say(f"This server: {cfg['host']}\n")
    say("BPRW_LINK=" + make_link(cfg))
    if sys.stdout.isatty():
        say()
        show_qr(make_link(cfg))
    say(f"\nCores in this link: {', '.join(enabled_cores())} (the foreign image builds only these).")
    say(f"Open TCP {cfg['port']} and TCP+UDP {cfg['tunnel_port']} on this server's firewall.")


# --- the menu ------------------------------------------------------------------------------------
def read_key(fd):
    ch = os.read(fd, 1)
    if ch == b"\x1b":   # an arrow sends ESC [ A; a lone ESC means back
        while select_io.select([fd], [], [], 0.05)[0] and len(ch) < 3:
            ch += os.read(fd, 1)
    return {b"\x1b[A": "up", b"\x1bOA": "up", b"k": "up", b"\x1b[B": "down", b"\x1bOB": "down", b"j": "down",
            b"\x1b[C": "right", b"\x1bOC": "right", b"\x1b[D": "left", b"\x1bOD": "left", b" ": "space", b"\r": "enter", b"\n": "enter", b"\x1b": "back", b"q": "back", b"0": "back",
            b"\x03": "quit", b"\x04": "quit", b"": "quit", b"a": "all"}.get(ch, ch.decode(errors="ignore"))


def choose(title, items, multi=False):
    """items: [(value, label)], a value of None is a heading. Returns a value (a list when
    multi), or None for back. Arrows or j/k move, space marks, enter confirms."""
    values = [v for v, _ in items if v is not None]
    if not (termios and sys.stdin.isatty() and sys.stdout.isatty()):
        return choose_plain(title, items, values, multi)
    at, marked, drawn = 0, set(), 0
    help_line = ("space mark | a all | enter start | q back" if multi else "arrows move | enter select | q back")
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        attrs = termios.tcgetattr(fd)
        attrs[3] &= ~termios.ISIG   # Ctrl-C arrives as a key, so the screen is restored
        termios.tcsetattr(fd, termios.TCSADRAIN, attrs)
        sys.stdout.write("\x1b[?25l")
        while True:
            lines, row = [], 0
            for value, label in items:
                if value is None:
                    lines.append(f"  \x1b[1m{label}\x1b[0m")
                    continue
                box = ("[x] " if value in marked else "[ ] ") if multi else ""
                if value == values[at]:
                    row = len(lines)
                    lines.append(f"\x1b[36m> {box}{label}\x1b[0m")
                else:
                    lines.append(f"  {box}{label}")
            size = shutil.get_terminal_size()
            height = max(3, size.lines - 4)
            top = max(0, min(row - height // 2, len(lines) - height))
            frame = [f"\x1b[1m{title}\x1b[0m"] + lines[top:top + height] + [f"\x1b[2m{help_line}\x1b[0m"]
            if drawn:
                sys.stdout.write(f"\x1b[{drawn}F")
            sys.stdout.write("\x1b[J\x1b[?7l" + "\n".join(frame) + "\n\x1b[?7h")
            sys.stdout.flush()
            drawn = len(frame)
            key = read_key(fd)
            if key in ("up", "down"):
                at = (at + (1 if key == "down" else -1)) % len(values)
            elif key == "space" and multi:
                marked ^= {values[at]}
            elif key == "all" and multi:
                marked = set() if len(marked) == len(values) else set(values)
            elif key == "enter":
                if not multi:
                    return values[at]
                return [v for v in values if v in marked] or [values[at]]
            elif key == "back":
                return None
            elif key == "quit":
                raise KeyboardInterrupt
            elif not multi and key.isdigit() and int(key) <= len(values):
                return values[int(key) - 1]
    finally:
        sys.stdout.write("\x1b[?25h")
        sys.stdout.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def choose_plain(title, items, values, multi):
    say("\n" + title)
    for value, label in items:
        say(f"  {label}" if value is None else f"{values.index(value) + 1:>3}) {label}")
    text = input("Numbers, e.g. 1,3 (0 back): " if multi else "Number (0 back): ").strip()
    if text in ("", "0"):
        return None
    try:
        picked = [values[int(n) - 1] for n in text.split(",") if int(n) > 0]
    except (ValueError, IndexError):
        say("error: bad input")
        return choose_plain(title, items, values, multi)
    return (picked if multi else picked[0]) if picked else None


def ask(question, default=""):
    return input(f"{question}{f' [{default}]' if default else ''} (0 back): ").strip() or default


FAMILIES = [   # how the build branches: core -> family -> method
    ("backpack", [("TCP", ["tcp", "tcpmux", "stripe", "stealth", "pck"]), ("WebSocket", ["ws", "wss", "wsmux", "wssmux"]),
                  ("UDP-based", ["kcp", "quic", "udp"]),
                  ("HTTPS", ["naive", "xhttp", "vision"]), ("ICMP", ["xdi"]),
                  ("Experimental", ["sudoku", "ledger", "tide", "chameleon"])]),
    ("eztunnel", [("TCP", ["tcp", "tcp-plain"]), ("WebSocket / HTTP", ["ws", "http"]), ("UDP-based", ["kcp"])]),
    ("ctunnel", [("TCP", ["tcp", "tcpmux", "pck"]), ("WebSocket", ["ws", "wsmux", "wss", "wssmux"]),
                 ("UDP-based", ["udp", "udpmux", "faketcp", "quic-datagram"]),
                 ("Native", ["atlas", "helios", "game-kcp"])]),
    ("dns", [("DNSTT / VayDNS", ["dnstt-socks", "dnstt-ssh", "vaydns-socks", "vaydns-ssh"]),
             ("NoizDNS", ["noizdns-socks", "noizdns-ssh"]), ("NaiveProxy", ["naive-socks", "naive-ssh"]),
             ("Slipstream", ["slipstream-socks", "slipstream-ssh"]), ("Soar", ["soar-direct", "soar-ssh"]),
             ("MasterDnsVPN", ["masterdns"])]),
]
NAMES = {"backpack": "BackPack", "eztunnel": "EZTunnel", "ctunnel": "C-Tunnel", "dns": "SlipGate / DNS tunnels"}


def result_note(spec, results):
    r = results.get(spec)
    if not r:
        return "not tested"
    return f"OK  {r['ms']} ms  {r['down']}/{r['up']} Mbit" if r["ok"] else "FAILED in last test"


def ensure_cores(cores):
    if any(not has_binary(c) for c in set(cores) - {"dns"}):
        say("Installing the cores first...")
        with STORE:
            cfg = config(need_host=False)
            if cfg.get("cores"):
                cfg["cores"] = [c for c in CORES if c in cfg["cores"] or c in cores]
                save("iran.json", cfg)
        cmd_install(None)


def ensure_host():
    """Asks for the address only when it cannot be found."""
    if (load("iran.json") or {}).get("host"):
        return True
    ip = detect_ip()
    if not ip:
        ip = ask("Could not detect the public IP. Enter it")
        if ip in ("", "0"):
            return False
    config(ip)
    say(f"This server: {ip}")
    return True


def test_menu():
    results = {r["spec"]: r for r in load("results.json") or []}
    how = choose("Connection test", [("all", f"All {len(select(None))} tunnels"), ("some", "Choose tunnels")])
    if how is None:
        return
    only = None
    if how == "some":
        items = []
        for core, families in FAMILIES:
            if core not in enabled_cores():
                continue
            items.append((None, NAMES[core]))
            items += [(f"{core}/{m}", f"{core + '/' + m:<20}{result_note(f'{core}/{m}', results)}")
                      for _, methods in families for m in methods]
        picked = choose("Mark the tunnels to test", items, multi=True)
        if not picked:
            return
        only = ",".join(picked)
    ensure_cores({s.split("/")[0] for s in select(only)})
    cmd_test(argparse.Namespace(only=only, size=4))


def tree_rows(nodes, opened, prefix="", path=()):
    """The visible lines of a tree [(label, value, children)]: [(drawing, label, value, path, has children)]."""
    rows = []
    for i, (label, value, children) in enumerate(nodes):
        last, here = i == len(nodes) - 1, path + (i,)
        stem = prefix + ("\u2514\u2500 " if last else "\u251c\u2500 ")
        if children:
            stem += "\u25be " if here in opened else "\u25b8 "
        rows.append((stem, label, value, here, bool(children)))
        if children and here in opened:
            rows += tree_rows(children, opened, prefix + ("   " if last else "\u2502  "), here)
    return rows


def choose_tree(title, nodes, opened=None):
    """A tree to walk: enter or right opens a branch, left closes it; enter on a leaf returns its value."""
    opened = set() if opened is None else opened
    if not (termios and sys.stdin.isatty() and sys.stdout.isatty()):
        rows = tree_rows(nodes, AllPaths())
        values = [v for _, _, v, _, _ in rows if v is not None]
        say("\n" + title)
        for stem, label, value, _, _ in rows:
            say(stem + (f"{values.index(value) + 1}) " if value is not None else "") + label)
        text = input("Number (0 back): ").strip()
        return values[int(text) - 1] if text.isdigit() and 0 < int(text) <= len(values) else None
    at, drawn = (0,), 0
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        attrs = termios.tcgetattr(fd)
        attrs[3] &= ~termios.ISIG
        termios.tcsetattr(fd, termios.TCSADRAIN, attrs)
        sys.stdout.write("\x1b[?25l")
        while True:
            rows = tree_rows(nodes, opened)
            row = next((i for i, r in enumerate(rows) if r[3] == at), 0)
            stem, label, value, at, branch = rows[row]
            lines = [f"\x1b[36m{r[0]}\x1b[7m{r[1]}\x1b[0m" if i == row else r[0] + r[1] for i, r in enumerate(rows)]
            height = max(3, shutil.get_terminal_size().lines - 4)
            top = max(0, min(row - height // 2, len(lines) - height))
            frame = [f"\x1b[1m{title}\x1b[0m"] + lines[top:top + height] + [
                "\x1b[2marrows move | enter open/select | \u2190 close | q back\x1b[0m"]
            if drawn:
                sys.stdout.write(f"\x1b[{drawn}F")
            sys.stdout.write("\x1b[J\x1b[?7l" + "\n".join(frame) + "\n\x1b[?7h")
            sys.stdout.flush()
            drawn = len(frame)
            key = read_key(fd)
            if key in ("up", "down"):
                at = rows[(row + (1 if key == "down" else -1)) % len(rows)][3]
            elif key in ("enter", "space", "right"):
                if branch:
                    if at in opened and key != "right":
                        opened.discard(at)
                    else:
                        opened.add(at)
                elif key != "right":
                    return value
            elif key == "left":
                if branch and at in opened:
                    opened.discard(at)
                elif len(at) > 1:
                    at = at[:-1]
            elif key == "back":
                return None
            elif key == "quit":
                raise KeyboardInterrupt
    finally:
        sys.stdout.write("\x1b[?25h")
        sys.stdout.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


class AllPaths:
    def __contains__(self, path):
        return True


def build_menu():
    """Core -> family -> method -> ports -> confirm; q or 0 goes one branch back."""
    results = load("results.json") or []
    by_spec = {r["spec"]: r for r in results}
    top = best(results)
    step, spec, ports, port = 0, None, None, None
    opened = set()
    while step >= 0:
        if step == 0:
            nodes = [(NAMES[c], None, [(family, None, [(f"{m:<17}{result_note(f'{c}/{m}', by_spec)}", f"{c}/{m}", None)
                                                      for m in methods]) for family, methods in families])
                     for c, families in FAMILIES if c in enabled_cores()]
            if top:
                nodes.insert(0, (f"Best of the last test: {top}", top, None))
            spec = choose_tree("Build tunnel", nodes, opened)
            step = 3 if spec else -1
        elif step == 3 and spec.startswith("dns/"):
            say(f"\nTunnel: {spec} (gives a SOCKS5 proxy on this server)")
            listen = ask("Proxy address", "127.0.0.1:1080")
            if listen == "0":
                step = 0
                continue
            try:
                cmd_apply(argparse.Namespace(spec=spec, ports=None, listen=listen))
                return
            except SystemExit as e:
                say(str(e))
                step = 0
        elif step == 3:
            say(f"\nTunnel: {spec}")
            ports = ask("Ports to forward, e.g. 443,8443=2053")
            if ports in ("", "0"):
                step = 0
                continue
            taken = used_ports(config(), tunnels())
            port = ask("Tunnel port between the two servers",
                       str(next(n for n in range(FIRST_PORT, 65536) if n not in taken)))
            if port == "0":
                continue
            try:
                parse_ports(ports)
                assert 0 < int(port) < 65536
                step = 4
            except SystemExit as e:
                say(str(e))
            except (ValueError, AssertionError):
                say("error: bad port")
        else:
            if choose(f"Build {spec}, forward {ports}, tunnel port {port}?",
                      [(True, "Yes, build it"), (False, "No, change the ports")]):
                ensure_cores({spec.split("/")[0]})
                name = add_tunnel(spec, ports, port=port)
                say(f"Saved: {name}")
                if not install_service():
                    say("No systemd here: run 'bprw daemon' and keep it running.")
                return
            step = 3


def manage_menu():
    while True:
        items = tunnels()
        if not items:
            say("\nNo tunnel is built yet.")
            return
        name = choose("Manage > tunnel", [(n, f"{n:<24}{'on ' if t['on'] else 'off'}  {describe(t)}")
                                          for n, t in items.items()])
        if name is None:
            return
        what = choose(f"Manage > {name}", [("logs", "Show logs"), ("restart", "Restart"),
                                           ("stop" if items[name]["on"] else "start",
                                            "Stop" if items[name]["on"] else "Start"), ("remove", "Remove")])
        if what == "logs":
            say(log_tail(name, 30) or "(no log yet)")
        elif what and (what != "remove" or choose(f"Remove {name}?", [(False, "No"), (True, "Yes, remove it")])):
            change_tunnel(name, what)
            say("Done (the daemon applies it in a few seconds).")


def cores_menu():
    picked = choose("Cores this server uses (the others are neither installed nor built)",
                    [(c, NAMES[c]) for c in CORES], multi=True)
    if not picked:
        return
    if any(t["spec"].split("/")[0] not in picked for t in tunnels().values()):
        die("remove the tunnels of a core before you disable it")
    cmd_install(argparse.Namespace(cores=",".join(picked)))
    say("Put the new link (menu: Link) in BPRW_LINK and deploy the foreign server again.")


def menu():
    last = None
    while True:
        say()
        if not (load("iran.json") or {}).get("host"):
            found = last = last or detect_ip()
            if found:
                config(found)
        choice = choose(f"Backpack-Railway | this server: {(load('iran.json') or {}).get('host') or last or 'detecting on first use'}", [
            (None, "Tunnels"), ("test", "Connection test"), ("build", "Build tunnel"), ("manage", "Manage"),
            (None, "Setup"), ("panel", "Web panel"), ("cores", "Cores"), ("link", "Link for the foreign server"), ("qr", "Links and QR codes"), ("results", "Last test results"),
            ("resolvers", "DNS resolvers"),
            ("install", "Install / update cores")])
        try:
            if choice is None:
                return
            if choice in ("test", "build", "link", "qr") and not ensure_host():
                continue
            if choice == "test":
                test_menu()
            elif choice == "build":
                build_menu()
            elif choice == "manage":
                manage_menu()
            elif choice == "link":
                cmd_link(argparse.Namespace(host=None, port=None, tunnel_port=None))
            elif choice == "qr":
                found = links()
                which = choose("Links and QR codes", [(i, title) for i, title, _ in found])
                if which:
                    cmd_qr(argparse.Namespace(which=which))
            elif choice == "results":
                table(load("results.json") or [])
            elif choice == "resolvers":
                cfg = config()
                text = ask("Resolvers, e.g. 2.188.21.130,8.8.8.8 (auto = choose itself)",
                           ",".join(cfg.get("resolvers") or []) or "auto")
                if text != "0":
                    cfg["resolvers"] = None if text == "auto" else parse_resolvers(text)
                    save("iran.json", cfg)
            elif choice == "install":
                cmd_install(None)
            elif choice == "cores":
                cores_menu()
            elif choice == "panel":
                cmd_panel(argparse.Namespace(port=None, password=None))
        except SystemExit as e:
            say(str(e))
        except (ValueError, IndexError):
            say("error: bad input")
        except (OSError, subprocess.CalledProcessError) as e:
            say(f"error: {e}")


def main():
    p = argparse.ArgumentParser(prog="bprw", description="Backpack-Railway tunnels, driven from the Iran server")
    p.add_argument("--version", action="version", version="bprw " + VERSION)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("install")
    s.add_argument("--cores", help="what this server uses: backpack,eztunnel,ctunnel,dns")
    s.set_defaults(run=cmd_install)
    s = sub.add_parser("panel")
    s.add_argument("--port", type=int), s.add_argument("--password")
    s.set_defaults(run=cmd_panel)
    sub.add_parser("daemon").set_defaults(run=cmd_daemon)
    s = sub.add_parser("socks-pipe")   # used by ssh itself
    s.add_argument("proxy", type=int)
    s.add_argument("host")
    s.add_argument("port", type=int)
    s.set_defaults(run=cmd_socks_pipe)
    s = sub.add_parser("run")
    s.add_argument("name")
    s.set_defaults(run=cmd_run)
    s = sub.add_parser("qr", help="links and their QR codes")
    s.add_argument("which", nargs="?", help="bprw, proxy, slipnet or a name from the list")
    s.set_defaults(run=cmd_qr)
    s = sub.add_parser("link")
    s.add_argument("--host"), s.add_argument("--port", type=int), s.add_argument("--tunnel-port", type=int)
    s.set_defaults(run=cmd_link)
    s = sub.add_parser("test")
    s.add_argument("--only", help="e.g. eztunnel,backpack/ws")
    s.add_argument("--size", type=int, default=4, help="MB per direction")
    s.set_defaults(run=cmd_test)
    s = sub.add_parser("apply")
    s.add_argument("spec", help="core/method or 'best'")
    s.add_argument("--ports", help="port tunnels, e.g. 443,8443=2053")
    s.add_argument("--listen", help="DNS tunnels: the SOCKS5 proxy, default 127.0.0.1:1080")
    s.set_defaults(run=cmd_apply)
    s = sub.add_parser("agent")
    s.add_argument("--link")
    s.set_defaults(run=cmd_agent)
    args = p.parse_args()
    # a stopped service or closed terminal still runs the clean-up that stops the clients
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda *_: sys.exit(0))
    try:
        args.run(args) if args.cmd else menu()
    except (KeyboardInterrupt, EOFError):
        say()
    except (OSError, subprocess.CalledProcessError) as e:
        die(str(e))


if __name__ == "__main__":
    main()
