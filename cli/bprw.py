#!/usr/bin/env python3
"""bprw: build and test Backpack-Railway tunnels from the Iran server.

Iran server:     bprw install | link --host IP | test [--only ...] | apply CORE/METHOD --ports ... | serve
Foreign server:  bprw agent          (the link comes from the BPRW_LINK variable)

The foreign side dials the Iran server over TLS (certificate pinned in the link) and only does
what the Iran server asks: start or stop one of the known cores with a given configuration.
"""
import argparse, base64, hashlib, hmac, json, os, platform, queue, re, secrets, shutil, socket, ssl
import statistics, subprocess, sys, tarfile, tempfile, threading, time, urllib.request

ROOT = os.geteuid() == 0
BIN_DIR = os.environ.get("BPRW_BIN", "")
EZ_VERSION = "v0.18.0"   # the same release the image builds
MB = 1024 * 1024

CORES = {
    "backpack": ["tcp", "tcpmux", "ws", "wss", "wsmux", "wssmux", "kcp", "quic", "stealth"],
    "eztunnel": ["tcp", "tcp-plain", "kcp", "ws", "http"],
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


def binary(core):
    for p in (os.path.join(BIN_DIR, core) if BIN_DIR else "", os.path.join(data_dir(), "bin", core), shutil.which(core)):
        if p and os.access(p, os.X_OK):
            return p
    die(f"{core} is not installed: run 'bprw install' first")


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


def config():
    cfg = load("iran.json")
    if not cfg:
        die("run 'bprw link --host <public IP of this server>' first")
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
    say(f"\n  #  {'tunnel':<20}{'result':<8}{'ping ms':>9}{'down Mbit':>11}{'up Mbit':>9}")
    for i, r in enumerate(results, 1):
        if r["ok"]:
            say(f"{i:>3}  {r['spec']:<20}{'OK':<8}{r['ms']:>9}{r['down']:>11}{r['up']:>9}")
        else:
            say(f"{i:>3}  {r['spec']:<20}{'FAIL':<8}  {r['why']}")


def best(results):
    good = [r for r in results if r["ok"]]
    return max(good, key=lambda r: (min(r["down"], r["up"]), -r["ms"]))["spec"] if good else None


def has_systemd():
    return ROOT and os.path.isdir("/run/systemd/system")


def service(action):
    if has_systemd():
        return subprocess.run(["systemctl", action, "bprw"], capture_output=True).returncode == 0
    return False


def cmd_test(args):
    cfg, specs = config(), select(args.only)
    for core in {s.split("/")[0] for s in specs}:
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
        for i, spec in enumerate(specs, 1):
            say(f"[{i}/{len(specs)}] {spec} ...")
            try:
                r = run_one(spec, cfg, agent, args.size * MB)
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
    cfg = load("iran.json") or {"token": secrets.token_urlsafe(24), "port": 8880, "tunnel_port": 8881}
    cfg["host"] = args.host or cfg.get("host") or die("give --host <public IP of this server>")
    cfg["port"] = args.port or cfg["port"]
    cfg["tunnel_port"] = args.tunnel_port or cfg["tunnel_port"]
    save("iran.json", cfg)
    say("BPRW_LINK=" + make_link(cfg))
    say(f"\nOpen TCP {cfg['port']} and TCP+UDP {cfg['tunnel_port']} on this server's firewall.")


def menu():
    def ask(q, default=""):
        return input(f"{q}{f' [{default}]' if default else ''}: ").strip() or default

    while True:
        say("\n  1) Install cores\n  2) Show the link for the foreign server\n  3) Test all tunnels\n"
            "  4) Test chosen tunnels\n  5) Build the tunnel\n  6) Last results\n  0) Exit")
        choice = ask("Choose")
        try:
            if choice == "0":
                return
            if choice == "1":
                cmd_install(None)
            elif choice == "2":
                old = load("iran.json") or {}
                cmd_link(argparse.Namespace(host=ask("Public IP of this server", old.get("host", "")), port=None, tunnel_port=None))
            elif choice in ("3", "4"):
                only = None
                if choice == "4":
                    for i, s in enumerate(ALL, 1):
                        say(f"{i:>3}) {s}")
                    only = ",".join(ALL[int(n) - 1] for n in ask("Numbers, e.g. 1,3,11").split(",") if 0 < int(n) <= len(ALL))
                    if not only:
                        continue
                cmd_test(argparse.Namespace(only=only, size=4))
            elif choice == "5":
                results = load("results.json") or []
                table(results)
                pick = ask("Number from the table, core/method, or 'best'", "best")
                if pick.isdigit() and 0 < int(pick) <= len(results):
                    pick = results[int(pick) - 1]["spec"]
                cmd_apply(argparse.Namespace(spec=pick, ports=ask("Ports to forward, e.g. 443,8443=2053")))
            elif choice == "6":
                table(load("results.json") or [])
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
    s.add_argument("--ports", required=True, help="e.g. 443,8443=2053")
    s.set_defaults(run=cmd_apply)
    sub.add_parser("serve").set_defaults(run=cmd_serve)
    s = sub.add_parser("agent")
    s.add_argument("--link")
    s.set_defaults(run=cmd_agent)
    args = p.parse_args()
    try:
        args.run(args) if args.cmd else menu()
    except (KeyboardInterrupt, EOFError):
        say()
    except (OSError, subprocess.CalledProcessError) as e:
        die(str(e))


if __name__ == "__main__":
    main()
