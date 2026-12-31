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
import argparse, base64, hashlib, hmac, ipaddress, json, os, platform, queue, re, secrets, shutil, signal, socket
import ssl, statistics, subprocess, sys, tarfile, tempfile, threading, time, urllib.parse, urllib.request

ROOT = os.geteuid() == 0
BIN_DIR = os.environ.get("BPRW_BIN", "")
EZ_VERSION = "v0.18.0"   # the same release the image builds
MB = 1024 * 1024

CORES = {
    "backpack": ["tcp", "tcpmux", "ws", "wss", "wsmux", "wssmux", "kcp", "quic", "stealth"],
    "eztunnel": ["tcp", "tcp-plain", "kcp", "ws", "http"],
    # DNS tunnels: the servers run on the foreign server (SlipGate and MasterDnsVPN), the clients here
    "dns": ["dnstt-socks", "dnstt-ssh", "vaydns-socks", "vaydns-ssh", "slipstream-socks", "slipstream-ssh",
            "soar-direct", "soar-ssh", "masterdns"],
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
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(path + ".tmp", path)


def load(name):
    try:
        with open(os.path.join(data_dir(), name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def has_binary(core):
    for p in (os.path.join(BIN_DIR, core) if BIN_DIR else "", os.path.join(data_dir(), "bin", core), shutil.which(core)):
        if p and os.access(p, os.X_OK):
            return p
    return None


def binary(core):
    return has_binary(core) or die(f"{core} is not installed: run 'bprw install' first")


# --- cores -------------------------------------------------------------------------------------
def toml(section, values):
    return f"[{section}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in values.items())


def configs(spec, host, port, secret, maps):
    """maps: [(listen on Iran, target on the foreign server)] -> (iran config, foreign config)."""
    core, method = spec.split("/", 1)
    if core == "backpack":
        server = {"bind_addr": f"0.0.0.0:{port}", "transport": method, "token": secret,
                  "ports": [f"{a}={b}" for a, b in maps], "log_level": "info"}
        if method in ("wss", "wssmux", "quic"):
            server["tls_cert"], server["tls_key"] = certificate()
        client = {"remote_addr": f"{host}:{port}", "transport": method, "token": secret,
                  "connection_pool": 8, "retry_interval": 2, "log_level": "info"}
        return toml("server", server), toml("client", client)
    server = {"mode": "server", "tunnel_key": secret,
              "listeners": [{"addr": f"0.0.0.0:{port}", "transport": method,
                             "maps": [{"type": "tcp", "bind": a, "target": b} for a, b in maps]}]}
    client = {"mode": "client", "tunnel_key": secret,
              "paths": [{"addr": f"{host}:{port}", "transport": method, "connection_pool": 4, "retry_interval": 2}],
              "allowed_targets": sorted({b for _, b in maps})}
    return json.dumps(server), json.dumps(client)


def new_secret(spec):
    if not spec.startswith("eztunnel/"):
        return secrets.token_hex(24)
    # EZTunnel's own key format: 24 symbols and a check symbol (its src/tunnel_key.rs)
    alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
    data = "".join(secrets.choice(alphabet) for _ in range(24))
    data += alphabet[hashlib.blake2s(b"eztunnel tunnel key check\0" + data.encode()).digest()[0] & 31]
    return "-".join(data[i:i + 5] for i in range(0, 25, 5))


class Tunnel:
    """One running core process with its own configuration file and log."""

    def __init__(self, spec, config):
        if spec not in ALL:
            raise ValueError("unknown tunnel " + spec)
        core = spec.split("/")[0]
        self.dir = tempfile.mkdtemp(prefix="bprw-")
        path = os.path.join(self.dir, "config." + ("toml" if core == "backpack" else "json"))
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:   # it holds the key
            f.write(config)
        self.log = os.path.join(self.dir, "log")
        args = [binary(core), "-c" if core == "backpack" else "--config", path]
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


# --- DNS tunnels: client side (Iran) -----------------------------------------------------------
# Here the direction is the other way round: SlipGate and MasterDnsVPN serve on the foreign server,
# and this server runs their clients, which give a local SOCKS5 proxy. The clients and their settings
# come from the foreign server over the link, so nothing has to be downloaded from GitHub.
DNS_CLIENTS = ["vaydns-client", "slipstream-client", "soar-client", "masterdnsvpn-client"]
SSH_HOST = "127.0.0.2"   # where the foreign server's tunnel sshd listens


def client_of(method):
    if method == "masterdns":
        return "masterdnsvpn-client"
    return {"dnstt": "vaydns-client", "vaydns": "vaydns-client",
            "slipstream": "slipstream-client", "soar": "soar-client"}[method.split("-")[0]]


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

    def __init__(self, spec, info, listen, servers):
        method = spec.split("/")[1]
        self.dir = tempfile.mkdtemp(prefix="bprw-")
        self.log, self.procs, self.auth, self.ssh = os.path.join(self.dir, "log"), [], None, None
        host, _, port = listen.rpartition(":")
        program = binary(client_of(method))
        if method == "masterdns":
            self.start(self.masterdns(program, info, host, port, servers))
            return
        tag = info["tunnels"].get(method) or die(f"the foreign server does not run {method}")
        kind, backend = method.split("-")
        inner = f"127.0.0.1:{free_port()}" if backend == "ssh" else listen
        if kind in ("dnstt", "vaydns"):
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
        self.start(["ssh", "-F", "/dev/null", "-N", "-D", listen, "-p", port, "-l", info["user"],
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
        elif t["transport"] == "slipstream":
            info["tunnels"][t["tag"]] = {"domain": t["domain"], "cert": text("certs", t["domain"] + ".crt")}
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
    body = {"v": 1, "h": cfg["host"], "p": cfg["port"], "t": cfg["token"], "f": fingerprint()}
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


def config(host=None, port=None, tunnel_port=None):
    """The settings of this Iran server, made on first use."""
    cfg = load("iran.json") or {"token": secrets.token_urlsafe(24), "port": 8880, "tunnel_port": 8881}
    before = dict(cfg)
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
    return srv.getsockname()[1]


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
        return {"spec": spec, "ok": True, **measure(local, size, tunnel)}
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


def select(only):
    if not only:
        return ALL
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
    good = [r for r in results if r["ok"]]
    good = [r for r in good if not r["spec"].startswith("dns/")] or good
    return max(good, key=lambda r: (min(r["down"], r["up"]), -r["ms"]))["spec"] if good else None


def has_systemd():
    return ROOT and os.path.isdir("/run/systemd/system")


def service(action):
    if has_systemd():
        return subprocess.run(["systemctl", action, "bprw"], capture_output=True).returncode == 0
    return False


def cmd_test(args):
    cfg, specs = config(), select(args.only)
    for core in {s.split("/")[0] for s in specs} - {"dns"}:
        binary(core)
    was_running = service("is-active")
    if was_running:
        say("Pausing the bprw service for the test (the active tunnel stops until it ends).")
        service("stop")
    ctl, results = None, []
    try:
        ctl = Controller(cfg)
        say("Set this on the foreign server, then leave this window open:\n")
        say("  BPRW_LINK=" + make_link(cfg))
        say("\nWaiting for the foreign server...")
        agent = ctl.agent()
        say(f"Connected. Testing {len(specs)} tunnels on port {cfg['tunnel_port']}.")
        dns, dns_error, servers = None, "", []
        if any(s.startswith("dns/") for s in specs):
            try:
                dns, servers = fetch_dns(agent), resolvers()
                say("DNS resolvers: " + ", ".join(servers))
            except RuntimeError as e:
                dns_error = str(e)
        for i, spec in enumerate(specs, 1):
            say(f"[{i}/{len(specs)}] {spec} ...")
            try:
                if not spec.startswith("dns/"):
                    r = run_one(spec, cfg, agent, args.size * MB)
                elif dns:
                    r = run_dns(spec, dns, servers)
                else:
                    r = {"spec": spec, "ok": False, "why": dns_error, "log": ""}
            except ConnectionError:
                say("Lost the foreign server, waiting for it to come back...")
                agent = ctl.agent()
                r = run_one(spec, cfg, agent, args.size * MB)
            results.append(r)
            say("      " + (f"OK {r['ms']} ms, {r['down']} / {r['up']} Mbit/s" if r["ok"] else f"FAIL: {r['why']}"))
            save("results.json", results)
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


# --- the permanent tunnel ------------------------------------------------------------------------
def parse_ports(text):
    maps = []
    for item in text.split(","):
        listen, _, target = item.strip().partition("=")
        if not listen.isdigit() or not 0 < int(listen) < 65536:
            die(f"bad port '{item}'. Example: 443,8443=2053")
        target = target or listen
        if target.isdigit():
            target = "127.0.0.1:" + target
        maps.append([f"0.0.0.0:{listen}", target])
    return maps


def cmd_apply(args):
    cfg = config()
    spec = args.spec
    if spec == "best":
        spec = best(load("results.json") or [])
        if not spec:
            die("no successful test result yet: run 'bprw test'")
    if spec not in ALL:
        die(f"unknown tunnel '{spec}'. Known: {', '.join(ALL)}")
    if spec.startswith("dns/"):
        method = spec.split("/")[1]
        info = load("dns.json") or die("run a DNS connection test first")
        binary(client_of(method))
        listen = args.listen or "127.0.0.1:1080"
        host, _, port = listen.rpartition(":")
        if host not in ("127.0.0.1", "0.0.0.0") or not port.isdigit() or not 0 < int(port) < 65536:
            die("--listen is 127.0.0.1:PORT or 0.0.0.0:PORT")
        if host == "0.0.0.0" and not method.startswith(("dnstt-socks", "vaydns-socks", "slipstream-socks")):
            die("this tunnel's proxy has no password: keep it on 127.0.0.1")
        save("active.json", {"spec": spec, "listen": listen})
        say(f"Saved: {spec}, SOCKS5 proxy on {listen}")
        if method.endswith("-socks"):
            say(f"Proxy login: user {info['user']}, password {info['password']}")
    else:
        if not args.ports:
            die("give --ports, e.g. --ports 443,8443=2053")
        binary(spec.split("/")[0])
        maps = parse_ports(args.ports)
        if any(int(a.rsplit(":", 1)[1]) in (cfg["port"], cfg["tunnel_port"]) for a, _ in maps):
            die("a forwarded port is the control or tunnel port")
        save("active.json", {"spec": spec, "maps": maps, "secret": new_secret(spec)})
        say(f"Saved: {spec}, ports {args.ports}")
    if has_systemd():
        unit = ("[Unit]\nDescription=Backpack-Railway tunnel\nAfter=network-online.target\n\n[Service]\n"
                f"ExecStart={sys.executable} {os.path.realpath(__file__)} serve\nEnvironment=BPRW_DATA={data_dir()}\n"
                "Restart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n")
        with open("/etc/systemd/system/bprw.service", "w") as f:
            f.write(unit)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "bprw"], check=True, capture_output=True)
        subprocess.run(["systemctl", "restart", "bprw"], check=True)
        say("The bprw service is running (journalctl -u bprw -f).")
    else:
        say("No systemd here: run 'bprw serve' and keep it running.")


def cmd_serve(_):
    cfg, active = config(), load("active.json")
    if not active:
        die("nothing to serve: run 'bprw apply' first")
    if active["spec"].startswith("dns/"):
        return serve_dns(active)   # needs no control channel: the servers always run
    server, client = configs(active["spec"], cfg["host"], cfg["tunnel_port"], active["secret"], active["maps"])
    ctl, tunnel, agent = Controller(cfg), Tunnel(active["spec"], server), None
    say(f"serving {active['spec']}")
    try:
        while True:
            try:
                new = ctl.agent(timeout=10)
                if agent:
                    agent.close()
                agent = new
                agent.call(cmd="active", spec=active["spec"], config=client)
                say("foreign server connected")
            except queue.Empty:
                if agent:
                    try:
                        agent.call(cmd="ping")
                    except (OSError, ValueError, RuntimeError):
                        agent.close()
                        agent = None
            except (OSError, ValueError, RuntimeError) as e:
                say(f"foreign server: {e}")
                agent = None
            if tunnel.proc.poll() is not None:
                say("core stopped, restarting: " + tunnel.tail(active["secret"]))
                tunnel.stop()
                tunnel = Tunnel(active["spec"], server)
    finally:
        tunnel.stop()


def serve_dns(active):
    info = load("dns.json") or die("run a DNS connection test first")
    tunnel = None
    say(f"serving {active['spec']} on {active['listen']}")
    try:
        while True:
            if not tunnel or not tunnel.alive():
                if tunnel:
                    say("client stopped, restarting: " + tunnel.tail(info["password"]))
                    tunnel.stop()
                    time.sleep(3)
                tunnel = DnsTunnel(active["spec"], info, active["listen"], resolvers())
            tunnel.step()
            time.sleep(2)
    finally:
        if tunnel:
            tunnel.stop()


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
    if wanted and wanted.get("f") != link["f"]:
        wanted = None   # state of another Iran server
    target = serve_target()

    def stop(name):
        if name in running:
            running.pop(name)[0].stop()

    def start(name, spec, conf):
        stop(name)
        running[name] = (Tunnel(spec, conf), spec, conf)

    def revive():
        for name, (t, spec, conf) in list(running.items()):
            if name == "active" and t.proc.poll() is not None:
                say("[bprw] the active tunnel stopped, starting it again")
                start(name, spec, conf)

    if wanted:   # keeps working while the Iran control port cannot be reached
        start("active", wanted["spec"], wanted["config"])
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
                            stop("active")   # it dials the same port the test uses
                            start("test", msg["spec"], msg["config"])
                            say("[bprw] testing " + msg["spec"])
                        elif cmd == "stop":
                            stop("test")
                        elif cmd == "active":
                            now = {"spec": msg["spec"], "config": msg["config"], "f": link["f"]}
                            if wanted != now or "active" not in running:
                                start("active", msg["spec"], msg["config"])
                                wanted = now
                                save("agent.json", now)
                                say("[bprw] active tunnel: " + msg["spec"])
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
            if wanted and "active" not in running:
                start("active", wanted["spec"], wanted["config"])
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
        with tarfile.open(path) as t:
            entry = next(m for m in t.getmembers() if m.isfile() and os.path.basename(m.name) == member)
            with t.extractfile(entry) as src, open(dest + ".tmp", "wb") as out:
                shutil.copyfileobj(src, out)
    os.chmod(dest + ".tmp", 0o755)
    os.replace(dest + ".tmp", dest)


def cmd_install(_):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine()) or die("unsupported CPU")
    ez_arch = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
    bin_dir = os.path.join(data_dir(), "bin")
    os.makedirs(bin_dir, exist_ok=True)
    fetch("https://github.com/AminMGMT/BackPack/releases/latest/download", f"backpack_linux_{arch}.tar.gz",
          "backpack", os.path.join(bin_dir, "backpack"))
    fetch(f"https://github.com/B3hnamR/EZTunnel/releases/download/{EZ_VERSION}", f"eztunnel-linux-{ez_arch}.tar.gz",
          "eztunnel", os.path.join(bin_dir, "eztunnel"))
    if ROOT:
        here, there = os.path.realpath(__file__), "/usr/local/bin/bprw"
        if here != there:
            shutil.copyfile(here, there)
            os.chmod(there, 0o755)
    say("Installed.")


def cmd_link(args):
    manual = (load("iran.json") or {}).get("manual")
    host = args.host or (None if manual else detect_ip())   # the address may have changed
    cfg = config(host, args.port, args.tunnel_port)
    if args.host:
        save("iran.json", {**cfg, "manual": True})
    say(f"This server: {cfg['host']}\n")
    say("BPRW_LINK=" + make_link(cfg))
    say(f"\nOpen TCP {cfg['port']} and TCP+UDP {cfg['tunnel_port']} on this server's firewall.")


# --- the menu ------------------------------------------------------------------------------------
def read_key(fd):
    ch = os.read(fd, 1)
    if ch == b"\x1b":   # an arrow sends ESC [ A; a lone ESC means back
        while select_io.select([fd], [], [], 0.05)[0] and len(ch) < 3:
            ch += os.read(fd, 1)
    return {b"\x1b[A": "up", b"\x1bOA": "up", b"k": "up", b"\x1b[B": "down", b"\x1bOB": "down", b"j": "down",
            b" ": "space", b"\r": "enter", b"\n": "enter", b"\x1b": "back", b"q": "back", b"0": "back",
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
    ("backpack", [("TCP", ["tcp", "tcpmux", "stealth"]), ("WebSocket", ["ws", "wss", "wsmux", "wssmux"]),
                  ("UDP-based", ["kcp", "quic"])]),
    ("eztunnel", [("TCP", ["tcp", "tcp-plain"]), ("WebSocket / HTTP", ["ws", "http"]), ("UDP-based", ["kcp"])]),
    ("dns", [("DNSTT / VayDNS", ["dnstt-socks", "dnstt-ssh", "vaydns-socks", "vaydns-ssh"]),
             ("Slipstream", ["slipstream-socks", "slipstream-ssh"]), ("Soar", ["soar-direct", "soar-ssh"]),
             ("MasterDnsVPN", ["masterdns"])]),
]
NAMES = {"backpack": "BackPack", "eztunnel": "EZTunnel", "dns": "DNS tunnels"}


def result_note(spec, results):
    r = results.get(spec)
    if not r:
        return "not tested"
    return f"OK  {r['ms']} ms  {r['down']}/{r['up']} Mbit" if r["ok"] else "FAILED in last test"


def ensure_cores(cores):
    if any(not has_binary(c) for c in set(cores) - {"dns"}):
        say("Installing the cores first...")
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
    how = choose("Connection test", [("all", f"All {len(ALL)} tunnels"), ("some", "Choose tunnels")])
    if how is None:
        return
    only = None
    if how == "some":
        items = []
        for core, families in FAMILIES:
            items.append((None, NAMES[core]))
            items += [(f"{core}/{m}", f"{core + '/' + m:<20}{result_note(f'{core}/{m}', results)}")
                      for _, methods in families for m in methods]
        picked = choose("Mark the tunnels to test", items, multi=True)
        if not picked:
            return
        only = ",".join(picked)
    ensure_cores({s.split("/")[0] for s in select(only)})
    cmd_test(argparse.Namespace(only=only, size=4))


def build_menu():
    """Core -> family -> method -> ports -> confirm; q or 0 goes one branch back."""
    results = load("results.json") or []
    by_spec = {r["spec"]: r for r in results}
    top = best(results)
    step, core, family, spec, ports, port = 0, None, None, None, None, None
    while step >= 0:
        if step == 0:
            items = [(c, NAMES[c]) for c, _ in FAMILIES]
            if top:
                items.insert(0, ("best", f"Best of the last test: {top}"))
            core = choose("Build tunnel > core", items)
            if core == "best":
                spec, step = top, 3
            else:
                step = 1 if core else -1
        elif step == 1:
            family = choose(f"Build tunnel > {NAMES[core]} > transport",
                            [(name, f"{name:<20}{', '.join(ms)}") for name, ms in dict(FAMILIES)[core]])
            step = 2 if family else 0
        elif step == 2:
            method = choose(f"Build tunnel > {NAMES[core]} > {family} > method",
                            [(m, f"{m:<12}{result_note(f'{core}/{m}', by_spec)}")
                             for m in dict(dict(FAMILIES)[core])[family]])
            spec = f"{core}/{method}"
            step = 3 if method else 1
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
            port = ask("Tunnel port between the two servers", str(config()["tunnel_port"]))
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
                config(tunnel_port=int(port))
                cmd_apply(argparse.Namespace(spec=spec, ports=ports, listen=None))
                return
            step = 3


def manage_menu():
    while True:
        active = load("active.json")
        if not active:
            say("\nNo tunnel is built yet.")
            return
        state = "running" if service("is-active") else "not running as a service"
        ports = active.get("listen") or ",".join(f"{a.rsplit(':', 1)[1]}={b}" for a, b in active["maps"])
        what = choose(f"Manage > {active['spec']} ({state})  {ports}",
                      [("logs", "Show logs"), ("restart", "Restart"), ("remove", "Remove the tunnel")])
        if what is None:
            return
        if what == "logs":
            if has_systemd():
                subprocess.run(["journalctl", "-u", "bprw", "-n", "30", "--no-pager"])
            else:
                say("No systemd here: the logs are where 'bprw serve' runs.")
        elif what == "restart":
            say("Restarted." if service("restart") else "No service: run 'bprw serve' again.")
        elif choose("Remove the tunnel?", [(False, "No"), (True, "Yes, remove it")]):
            if has_systemd():
                subprocess.run(["systemctl", "disable", "--now", "bprw"], capture_output=True)
                try:
                    os.remove("/etc/systemd/system/bprw.service")
                except FileNotFoundError:
                    pass
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
            os.remove(os.path.join(data_dir(), "active.json"))
            say("Removed. On the foreign server, delete BPRW_LINK if you no longer use bprw.")
            return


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
            (None, "Setup"), ("link", "Link for the foreign server"), ("results", "Last test results"),
            ("resolvers", "DNS resolvers"),
            ("install", "Install / update cores")])
        try:
            if choice is None:
                return
            if choice in ("test", "build", "link") and not ensure_host():
                continue
            if choice == "test":
                test_menu()
            elif choice == "build":
                build_menu()
            elif choice == "manage":
                manage_menu()
            elif choice == "link":
                cmd_link(argparse.Namespace(host=None, port=None, tunnel_port=None))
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
        except SystemExit as e:
            say(str(e))
        except (ValueError, IndexError):
            say("error: bad input")
        except (OSError, subprocess.CalledProcessError) as e:
            say(f"error: {e}")


def main():
    p = argparse.ArgumentParser(prog="bprw", description="Backpack-Railway tunnels, driven from the Iran server")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("install").set_defaults(run=cmd_install)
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
    sub.add_parser("serve").set_defaults(run=cmd_serve)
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
