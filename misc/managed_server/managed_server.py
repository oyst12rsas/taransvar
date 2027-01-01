#!/usr/bin/python3
"""Status of a special managed TaraSec server, for the owner's TaraSec app.

A special server (AI dispatcher, mail server, log archive, ...) does not run the
gateway web app or its database. This program gives such a server the same
paired-phone connection as the AI server's alerts:

  collect  root, every minute, no network input: runs the checks of the enabled
           roles, writes status.json and adds an alert when a state changes.
           With report_to set, it also sends the minute heartbeat to the TaraSec
           DB server, which shows it as status dots like any other server.
  serve    unprivileged HTTPS service: serves both to paired phones, and the
           pairing page. It cannot run checks or change the root-owned files.
  notify   root: puts a message in the phones' alerts, for other programs on this server.
  pair / devices / revoke / allow / operations / status / roles / configure   owner commands.

Cases and approved repairs are in server_operations.py, a separate root program.

A role is a JSON file with typed checks (see docs/MANAGED_SERVER.md). Roles
cannot contain shell commands, so adding one does not add a way to run code.
"""

import argparse
import base64
import fcntl
import grp
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

LIB = Path(os.environ.get("TARASEC_SERVER_LIB", "/usr/local/lib/tarasec-server"))
ETC = Path(os.environ.get("TARASEC_SERVER_ETC", "/etc/tarasec-server"))
STATE = Path(os.environ.get("TARASEC_SERVER_STATE", "/var/lib/tarasec-server"))      # written by root
WEB = Path(os.environ.get("TARASEC_SERVER_WEB", "/var/lib/tarasec-server-web"))      # written by the web service
GROUP = "tarasec-server"

SCHEMA = "tarasec.server_status.v1"
OPERATIONS_SCHEMA = "tarasec.server_operations.v1"
STATES = ("ok", "warn", "fail", "unknown")
NAME = re.compile(r"[A-Za-z0-9 ._-]{1,40}")            # what the app accepts as a source name
ROLE = re.compile(r"[a-z][a-z0-9-]{0,31}")
IDENT = re.compile(r"[a-z][a-z0-9_]{0,31}")
PLACE = re.compile(r"\{([a-z][a-z0-9_]*)\}")               # {setting}; a regex count such as {2} is left alone
UNIT = re.compile(r"[A-Za-z0-9@:._\\-]{1,200}")
HOLD = 3                    # runs a new state must last before it is announced
STALE_SECONDS = 600
FETCH_WARN, FETCH_FAIL = 30, 60                       # minutes since a phone last fetched alerts (it tries every 15)
TEST_SECONDS = 60           # least time between two test alerts asked for by phones
LEVELS = ("action", "upgrade", "info")
MAX_ALERTS = 200
MAX_FEED = 50
MAX_DEVICES = 10
DEFAULT_PORT = 8450                                  # the app tries this port by itself
PAIR_SECONDS = 600
MAX_BAD_CODES = 20
MAX_CONNECTIONS = 16
CHOICES = ("run", "no", "never")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")   # start of every P-256 public key


class ConfigError(Exception):
    pass


# ---- files ---------------------------------------------------------------------------------------

def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def write_json(path, value, mode=0o640, group=True):
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=1)
            if group and os.geteuid() == 0:
                os.fchown(handle.fileno(), 0, grp.getgrnam(GROUP).gr_gid)
            os.fchmod(handle.fileno(), mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_web(name):
    """The web service owns this file, so root must not trust or follow it blindly."""
    try:
        fd = os.open(WEB / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return {}
    with os.fdopen(fd, "rb") as handle:
        try:
            value = json.loads(handle.read(65536))
        except (ValueError, OSError, RecursionError):
            return {}
    return value if isinstance(value, dict) else {}


def read_devices():
    return {k: v for k, v in read_web("devices.json").items()
            if re.fullmatch(r"[0-9a-f]{64}", k) and isinstance(v, dict)}


# ---- approvals from phones -----------------------------------------------------------------------

def valid_key(key):
    """Base64 of an uncompressed P-256 public key, and nothing else."""
    try:
        raw = base64.b64decode(key, validate=True)
    except (ValueError, TypeError):
        return False
    return len(raw) == 91 and raw.startswith(P256)


def key_code(key):
    """What the phone shows for its key and the owner types on the server: 80 bits."""
    digest = hashlib.sha256(base64.b64decode(key)).digest()
    text = base64.b32encode(digest[:10]).decode()
    return "-".join(text[i:i + 4] for i in range(0, 16, 4))


def decision_text(pin, ask, argv_hash, choice):
    """What the phone signs. The hash is made from the command the phone showed."""
    return "\n".join(("tarasec-decision-v1", pin, ask, argv_hash, choice))


# ---- roles and configuration ---------------------------------------------------------------------

REQUIRED = {"libvirt": (), "unit": ("unit",), "http": ("url",), "tcp": ("port",), "file_age": ("path",), "disk": ("path",),
            "journal": ("unit", "pattern"), "journal_last": ("unit", "pattern"), "mail_queue": (), "memory": (), "load": (), "failed_units": (),
            "reboot": (), "summary": ("path", "item")}


def check_role(role, name):
    """Raise ConfigError unless the role file is well formed."""
    def need(condition, text):
        if not condition:
            raise ConfigError(f"role {name}: {text}")
    need(isinstance(role, dict) and role.get("schema") == 1, "schema must be 1")
    need(role.get("name") == name and ROLE.fullmatch(name), "name must match the file name")
    need(isinstance(role.get("title"), str) and 0 < len(role["title"]) <= 40, "title missing or too long")
    settings = role.get("settings", {})
    need(isinstance(settings, dict), "settings must be an object")
    for key, spec in settings.items():
        need(IDENT.fullmatch(key) and isinstance(spec, dict) and isinstance(spec.get("help"), str),
             f"bad setting {key}")
    requires = role.get("requires", [])
    need(isinstance(requires, list) and all(isinstance(r, str) and ROLE.fullmatch(r) for r in requires), "bad requires")
    checks = role.get("checks")
    need(isinstance(checks, list) and 0 < len(checks) <= 30, "needs 1-30 checks")
    seen = set()
    for check in checks:
        need(isinstance(check, dict) and IDENT.fullmatch(str(check.get("id", ""))), "check without a valid id")
        need(check["id"] not in seen, f"duplicate check {check['id']}")
        seen.add(check["id"])
        need(check.get("kind") in REQUIRED, f"check {check['id']}: unknown kind {check.get('kind')}")
        need(isinstance(check.get("title"), str) and 0 < len(check["title"]) <= 60, f"check {check['id']}: title")
        for field in REQUIRED[check["kind"]]:
            need(field in check, f"check {check['id']}: {field} missing")
        need(check.get("always", False) in (True, False), f"check {check['id']}: always must be true or false")
        for value in check.values():
            for key in PLACE.findall(value) if isinstance(value, str) else ():
                need(key in settings, f"check {check['id']}: unknown setting {key}")
        for field in ("pattern", "of"):
            if field in check:
                try:
                    re.compile(PLACE.sub("x", check[field]))
                except (re.error, TypeError):
                    need(False, f"check {check['id']}: bad {field}")
    return role


def load_role(name):
    if not ROLE.fullmatch(name):
        raise ConfigError(f"bad role name: {name}")
    # A role made by the owner wins over a shipped one with the same name.
    for directory in (ETC / "roles", LIB / "roles"):
        path = directory / f"{name}.json"
        if path.exists():
            try:
                return check_role(json.loads(path.read_text(encoding="utf-8")), name)
            except ValueError as error:
                raise ConfigError(f"role {name}: {error}") from None
    raise ConfigError(f"unknown role: {name}")


def expand_roles(names):
    """The chosen roles with the shared parts they require, each once and before the role that needs it."""
    result = []

    def add(name, path):
        if name in path:
            raise ConfigError(f"role {name} requires itself")
        if name not in result:
            for required in load_role(name).get("requires", []):
                add(required, path + [name])
            result.append(name)
    for name in names:
        add(name, [])
    return result


def all_roles():
    names = {p.stem for d in (LIB / "roles", ETC / "roles") if d.is_dir() for p in d.glob("*.json")}
    return [load_role(name) for name in sorted(names)]


def load_config():
    config = read_json(ETC / "config.json")
    if not isinstance(config, dict):
        raise ConfigError("not configured: run setup_managed_server.sh")
    return config


def check_bind(address):
    """Only a VPN, local network, hotspot or loopback address: this service is never for the open internet."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise ConfigError(f"not an IP address: {address}") from None
    if ip.version != 4 or ip.is_global or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise ConfigError(f"{address} is not a private IPv4 address; use the NetBird, local network or hotspot address")
    return str(ip)


def detect_unit(pattern):
    """The single installed service that matches, or None if there is none or several."""
    lines = command("systemctl", "list-units", "--all", "--plain", "--no-legend", "--type=service", pattern)
    units = [line.split()[0] for line in lines.splitlines() if line.split()]
    return units[0] if len(units) == 1 else None


def check_report_to(url):
    """The DB server's status endpoint, or "" to stop reporting."""
    if url in ("", "none"):
        return ""
    parts = urlsplit(url)
    if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or len(url) > 300):
        raise ConfigError("--report-to must be the DB server's status URL, for example "
                          "http://DB-SERVER/script/statusReport.php, or none")
    return url


def configure(name, bind, port, roles, values, unset=(), report_to=None):
    old = read_json(ETC / "config.json", {}) or {}
    name = name or old.get("name") or socket.gethostname()
    if not NAME.fullmatch(name):
        raise ConfigError("the server name may have 1-40 letters, digits, spaces, dots, _ and -")
    port = int(port or old.get("port") or DEFAULT_PORT)
    if not 1024 <= port <= 65535:
        raise ConfigError("port must be 1024-65535")
    bind = [check_bind(address) for address in dict.fromkeys(bind or old.get("bind") or [])]
    if not 1 <= len(bind) <= 8:
        raise ConfigError("choose 1-8 addresses with --bind")
    roles = list(dict.fromkeys(roles or old.get("roles") or []))
    if not roles:
        raise ConfigError("choose at least one role with --role (see --list-roles)")
    settings = dict(old.get("settings") or {})
    known = {}
    for role in map(load_role, expand_roles(roles)):
        for key, spec in role.get("settings", {}).items():
            if "from" not in spec:                      # "from" borrows a setting of a required role
                known[f"{role['name']}.{key}"] = spec
    for item in values:
        key, separator, value = item.partition("=")
        if not separator or key not in known:
            raise ConfigError(f"unknown setting {key}; known: " + ", ".join(sorted(known)))
        if not value or len(value) > 300 or any(ord(c) < 32 for c in value):
            raise ConfigError(f"bad value for {key}")
        settings[key] = value
    for key in unset:
        settings.pop(key, None)
    settings = {k: v for k, v in settings.items() if k in known}
    missing = []
    for key, spec in known.items():
        if key not in settings and spec.get("detect_unit"):
            found = detect_unit(spec["detect_unit"])
            if found:
                settings[key] = found
        if key not in settings and "default" not in spec:
            missing.append((key, spec))
    for key, spec in missing:
        print(f"Not set: {key} - {spec['help']}", file=sys.stderr)
    required = [key for key, spec in missing if spec.get("required")]
    if required:
        raise ConfigError("set these with --set name=value: " + ", ".join(required))
    config = {"schema": 1, "name": name, "bind": bind, "port": port, "roles": roles, "settings": settings}
    report_to = old.get("report_to", "") if report_to is None else check_report_to(report_to)
    if report_to:
        config["report_to"] = report_to
    if old.get("operations"):
        config["operations"] = old["operations"]
    write_json(ETC / "config.json", config)
    return config


# ---- checks --------------------------------------------------------------------------------------

def command(*argv, timeout=20):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=timeout, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    return result.stdout.decode("utf-8", "replace")


def level(value, warn, fail):
    return "fail" if value >= fail else "warn" if value >= warn else "ok"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def check_unit(c):
    if not UNIT.fullmatch(c["unit"]) or c["unit"].startswith("-"):
        return "unknown", "bad unit name"
    state = command("systemctl", "is-active", c["unit"]).strip() or "unknown"
    return ("ok" if state == "active" else "warn" if state in ("activating", "reloading") else "fail"), state


def check_http(c):
    if urlsplit(c["url"]).scheme not in ("http", "https"):
        return "unknown", "bad URL"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    started = time.monotonic()
    try:
        with opener.open(urllib.request.Request(c["url"], headers={"User-Agent": "tarasec-server"}), timeout=8) as r:
            code = r.status
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
    except (OSError, ValueError, urllib.error.URLError):
        return "fail", "no answer"
    took = time.monotonic() - started
    if code not in c.get("expect", [200]):
        return "fail", f"HTTP {code}"
    return "ok", f"answers in {took:.1f} s"


def check_tcp(c):
    try:
        with socket.create_connection((c.get("host", "127.0.0.1"), int(c["port"])), timeout=5):
            return "ok", "accepts connections"
    except (OSError, ValueError):
        return "fail", "no answer"


def check_file_age(c):
    try:
        age = max(0, int(time.time() - os.stat(c["path"]).st_mtime) // 60)
    except OSError:
        return "fail", "file missing"
    return level(age, c.get("warn", 15), c.get("fail", 60)), f"last written {age} min ago"


def check_disk(c):
    try:
        usage = shutil.disk_usage(c["path"])
    except OSError:
        return "fail", "path missing"
    percent = round(usage.used * 100 / max(1, usage.used + usage.free))    # as df counts it
    return level(percent, c.get("warn", 85), c.get("fail", 95)), f"{percent}% used, {usage.free / 1e9:.1f} GB free"


def finished_outages(events, now):
    """Outages that are over, as (first failure, last failure). events: (time, failed) of every call, oldest first.

    An outage is 3 or more failures, each at most 30 minutes after the one before, while at least half of
    the calls failed. It is over after 2 good calls and 5 minutes without a failure. Anything else, such as
    one failed call in an hour of good ones, is a fault of its own and not an outage.
    """
    groups = []
    for when, failed in events:
        if failed:
            if groups and when - groups[-1][-1] <= 1800:
                groups[-1].append(when)
            else:
                groups.append([when])
    over = []
    for group in groups:
        first, last = group[0], group[-1]
        calls = sum(1 for when, _ in events if first <= when <= last)
        good_after = sum(1 for when, failed in events if when > last and not failed)
        if len(group) >= 3 and 2 * len(group) >= calls and good_after >= 2 and now - last >= 300:
            over.append((first, last))
    return over


def check_calls(c, minutes):
    """Failed calls in the last minutes, without those of an outage that is over: the service works again."""
    now = time.time()
    # Look further back than the window: an outage must still be recognised when only its end is left in it.
    text = command("journalctl", "-u", c["unit"], "--since", f"-{minutes + 360}min", "-n", "50000", "-o", "short-unix",
                   "--no-pager", "-q", timeout=40)
    pattern, every = re.compile(c["pattern"]), re.compile(c["of"])
    events = []
    for line in text.splitlines():
        failed = bool(pattern.search(line[:2000]))
        if failed or every.search(line[:2000]):
            events.append((float(line.split()[0]), failed))
    outages = finished_outages(events, now)
    recent = [(when, failed) for when, failed in events if when >= now - minutes * 60]
    bad = [when for when, failed in recent if failed]
    left = [when for when in bad if not any(first <= when <= last for first, last in outages)]
    detail = f"{len(left)} of {len(recent)} in the last {minutes} min"
    if len(left) < len(bad):
        ended = time.strftime("%H:%M", time.gmtime(outages[-1][1]))     # its start may be before what was read
        detail += f", not counting an outage that ended {ended} UTC"
    return level(len(left), c.get("warn", 1), c.get("fail", 10)), detail


def check_journal(c):
    """Number of matching lines. The lines themselves are never reported."""
    if not UNIT.fullmatch(c["unit"]) or c["unit"].startswith("-"):
        return "unknown", "bad unit name"
    minutes = int(c.get("minutes", 60))
    if c.get("outages") is True and c.get("of"):
        return check_calls(c, minutes)
    text = command("journalctl", "-u", c["unit"], "--since", f"-{minutes}min", "-n", "50000", "-o", "cat", "--no-pager",
                   "-q", timeout=40)
    pattern = re.compile(c["pattern"])
    lines = [line[:2000] for line in text.splitlines()]
    count = sum(1 for line in lines if pattern.search(line))
    state = level(count, c.get("warn", 1), c.get("fail", 10))
    if c.get("of"):                                    # out of how many, e.g. all requests
        total = sum(1 for line in lines if re.search(c["of"], line))
        return state, f"{count} of {total} in the last {minutes} min"
    return state, f"{count} in the last {minutes} min"


def check_journal_last(c):
    """Time since the latest matching line, for work that should keep happening."""
    if not UNIT.fullmatch(c["unit"]) or c["unit"].startswith("-"):
        return "unknown", "bad unit name"
    limit = int(c.get("fail", 60))
    text = command("journalctl", "-u", c["unit"], "--since", f"-{limit}min", "-n", "50000", "-o", "short-unix",
                   "--no-pager", "-q", "-r", timeout=40)
    pattern = re.compile(c["pattern"])
    for line in text.splitlines():
        if pattern.search(line[:2000]):
            age = max(0, int(time.time() - float(line.split()[0])) // 60)
            return level(age, c.get("warn", 15), limit), f"{age} min ago"
    return "fail", f"none in the last {limit} min"


def check_summary(c):
    """One item of a summary another program on this server writes, such as the AI
    dispatcher's request counts and answer quality (server_ai tools/quality_summary.py)."""
    try:
        if os.stat(c["path"]).st_size > 65536:
            return "unknown", "summary too large"
        with open(c["path"], encoding="utf-8") as handle:
            data = json.load(handle)
        age = max(0, int(time.time() - float(data["generated"])) // 60)
        item = data["items"][c["item"]]
        state, detail = item["state"], item["detail"]
    except (OSError, ValueError, KeyError, TypeError):
        return "unknown", "no summary"
    if age > int(c.get("max_age", 30)):
        return "unknown", f"summary is {age} min old"
    if state not in ("ok", "warn", "fail") or not isinstance(detail, str):
        return "unknown", "unreadable summary"
    return state, "".join(ch if ch.isprintable() else " " for ch in detail)


def check_mail_queue(c):
    if not shutil.which("postqueue", path="/usr/sbin:/usr/bin"):
        return "unknown", "postqueue is not installed here"
    result = subprocess.run(["/usr/sbin/postqueue", "-j"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=30)
    if result.returncode:
        return "fail", "the mail queue could not be read"
    arrivals = [json.loads(line).get("arrival_time", 0) for line in result.stdout.splitlines() if line.strip()]
    if not arrivals:
        return "ok", "empty"
    hours = max(0, time.time() - min(arrivals)) / 3600
    state = max(level(len(arrivals), c.get("warn", 20), c.get("fail", 200)),
                level(hours, c.get("warn_hours", 2), c.get("fail_hours", 24)), key=("ok", "warn", "fail").index)
    return state, f"{len(arrivals)} waiting, oldest {hours:.0f} h"


def check_memory(c):
    info = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    total, free = (int(info[k].split()[0]) for k in ("MemTotal", "MemAvailable"))
    percent = round((total - free) * 100 / total)
    return level(percent, c.get("warn", 90), c.get("fail", 97)), f"{percent}% used, {free / 1048576:.1f} GiB available"


def check_load(c):
    load, cpus = os.getloadavg()[2], os.cpu_count() or 1      # 15 minutes
    return level(load / cpus, c.get("warn", 1.5), c.get("fail", 4)), f"{load:.1f} on {cpus} CPUs"


def check_failed_units(c):
    units = [line.split()[0] for line in command("systemctl", "list-units", "--failed", "--plain",
                                                 "--no-legend").splitlines() if line.split()]
    return ("warn" if units else "ok"), (", ".join(units[:5]) + (" ..." if len(units) > 5 else "") or "none")


def check_reboot(c):
    needed = Path("/run/reboot-required").exists()
    return ("warn" if needed else "ok"), ("needed" if needed else "not needed")


def check_libvirt(c):
    """Use the local system connection only. Never pass guest names to commands."""
    result = subprocess.run(
        ["/usr/bin/virsh", "--readonly", "--connect", "qemu:///system", "list", "--all"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=10, check=True)
    lines = result.stdout.decode("utf-8", "replace").strip().splitlines()
    if len(lines) < 2 or lines[0].split() != ["Id", "Name", "State"] or not re.fullmatch("-+", lines[1].strip()):
        return "unknown", "Unexpected libvirt response"
    guests = []
    for line in lines[2:]:
        match = re.fullmatch(r"\s*(?:\d+|-)\s+(.+?)\s+(running|idle|paused|in shutdown|shut off|crashed|pmsuspended|no state|blocked|dying|suspended|unknown)\s*", line)
        if not match:
            return "unknown", "Unrecognised virtual machine state"
        name, state = match.groups()
        guests.append({"name": name[:128], "state": state})
    running = sum(g["state"] == "running" for g in guests)
    off = sum(g["state"] == "shut off" for g in guests)
    other = len(guests) - running - off
    health = "fail" if any(g["state"] == "crashed" for g in guests) else "warn" if other else "ok"
    guests.sort(key=lambda g: ({"running": 1, "shut off": 2}.get(g["state"], 0), g["name"].casefold()))
    c["inventory"] = guests[:200]
    detail = f"{running} running, {off} shut off, {other} other"
    if len(guests) > 200:
        detail += f" (showing 200 of {len(guests)})"
    return health, detail


CHECKS = {name: globals()["check_" + name] for name in REQUIRED}
SYSTEM = {"name": "system", "title": "Server", "checks": [
    {"id": "disk", "title": "Disk", "kind": "disk", "path": "/"},
    {"id": "memory", "title": "Memory", "kind": "memory"},
    {"id": "load", "title": "Load", "kind": "load"},
    {"id": "failed_units", "title": "Failed services", "kind": "failed_units"},
    {"id": "reboot", "title": "Restart", "kind": "reboot"}]}


def fill(check, role, settings):
    """The check with its {settings} filled in, or None if one of them is not set."""
    result = {}
    for key, value in check.items():
        if isinstance(value, str):
            for name in PLACE.findall(value):
                spec = role.get("settings", {}).get(name, {})
                setting = settings.get(spec.get("from", f"{role['name']}.{name}"), spec.get("default"))
                if setting is None:
                    return None
                setting = re.escape(str(setting)) if key == "pattern" else str(setting)
                value = value.replace("{" + name + "}", setting)
        result[key] = value
    return result


def phone_role(now):
    """Whether warnings reach the owner. Without a phone that fetches them, every other alert here is lost."""
    revoked = read_json(STATE / "revoked.json", []) or []
    phones = [v for k, v in read_devices().items() if k not in revoked]
    # The web service writes these times: one that is not a plausible past time counts as never.
    times = [t for t in (v.get("alerts_at") for v in phones) if type(t) is int and 0 < t <= now + 60]
    if not phones:
        state, detail = "fail", "no phone is connected"
    elif not times:
        state, detail = "fail", "no connected phone has fetched alerts"
    else:
        age = max(0, int(now) - max(times)) // 60
        state, detail = level(age, FETCH_WARN, FETCH_FAIL), f"last fetched by a phone {age} min ago"
    return {"name": "phone", "title": "Alerts to your phone", "state": state,
            "checks": [{"id": "alerts", "title": "Phone alerts", "state": state, "detail": detail}]}


def run_role(role, settings):
    results = []
    for check in role["checks"]:
        filled = fill(check, role, settings)
        if filled is None:
            continue                                    # an optional part this server does not have
        try:
            state, detail = CHECKS[check["kind"]](filled)
        except Exception as error:                      # one broken check must not hide the others
            state, detail = "unknown", f"check failed ({type(error).__name__})"
        result = {"id": check["id"], "title": check["title"], "state": state, "detail": detail[:200]}
        if check["kind"] == "libvirt" and "inventory" in filled:
            result["guests"] = filled["inventory"]
        if check.get("always") is True:
            result["always"] = True                     # shown even when ok (the phone hides ok lines)
        results.append(result)
    return {"name": role["name"], "title": role["title"], "state": overall(results), "checks": results}


def overall(items):
    """Worst state. "unknown" ranks between ok and warn: it is never shown as healthy."""
    return max((i["state"] for i in items), key=("ok", "unknown", "warn", "fail").index, default="unknown")


# ---- collector -----------------------------------------------------------------------------------

def add_alert(outbox, kind, title, text, now):
    # Ids keep growing even if the state directory is lost: the app ignores ids it has already passed.
    number = max(outbox["last"] + 1, int(now))
    outbox["last"] = number
    outbox["items"] = (outbox["items"] + [{
        "id": number, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "level": kind, "title": title[:200], "text": text[:2000]}])[-MAX_ALERTS:]


TEST_TEXT = "This is a test. If your phone made a sound, alerts from this server reach you."


def notify(kind, title, text, now=None):
    """Queue a message from another program on this server. Returns its id."""
    def clean(value, keep=""):
        return "".join(c for c in value if c.isprintable() or c in keep).strip()
    title, text = clean(title), clean(text, "\n")
    if kind not in LEVELS or not title:
        raise ConfigError("give a level (" + ", ".join(LEVELS) + ") and a title")
    with open(STATE / ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        saved = read_json(STATE / "alerts.json", {}) or {}
        outbox = {"last": int(saved.get("last", 0)), "items": list(saved.get("items", []))}
        add_alert(outbox, kind, title, text, now or time.time())
        write_json(STATE / "alerts.json", {**saved, **outbox})
    return outbox["last"]


def update_alerts(status, memory, outbox, now):
    """Announce a state once it has lasted HOLD runs. A healthy first run is not announced."""
    server, current = status["name"], {}
    for role in status["roles"]:
        if role["name"] == "phone":
            continue        # an alert cannot report that alerts are not fetched; the status dots do
        for check in role["checks"]:
            key = f"{role['name']}.{check['id']}"
            old = memory.get(key) or {"announced": "ok", "state": "ok", "runs": HOLD}
            runs = min(old["runs"] + 1, HOLD) if old["state"] == check["state"] else 1
            announced = old["announced"]
            if check["state"] != announced and runs >= HOLD:
                announced = check["state"]
                what = f"{role['title']}: {check['title']}"
                if announced == "ok":
                    add_alert(outbox, "info", f"{server}: {check['title']} is OK again", f"{what}: {check['detail']}", now)
                elif announced == "fail":
                    add_alert(outbox, "action", f"{server}: {check['title']} has failed", f"{what}: {check['detail']}", now)
                elif announced == "warn":
                    add_alert(outbox, "info", f"{server}: check {check['title']}", f"{what}: {check['detail']}", now)
                else:
                    add_alert(outbox, "info", f"{server}: {check['title']} cannot be checked",
                              f"{what}: {check['detail']}", now)
            current[key] = {"announced": announced, "state": check["state"], "runs": runs}
    return current


def summary(status):
    words = {"ok": "OK", "warn": "check", "fail": "FAILED", "unknown": "unknown"}
    return "\n".join(f"{role['title']}: {check['title']} - {words[check['state']]} ({check['detail']})"
                     for role in status["roles"] for check in role["checks"])


def collect(now=None):
    now = now or time.time()
    with open(STATE / ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = load_config()
        roles = []
        try:
            names = expand_roles(config["roles"])
        except ConfigError:
            names = config["roles"]                     # the broken role is reported by name below
        for name in names:
            try:
                roles.append(run_role(load_role(name), config.get("settings", {})))
            except ConfigError as error:
                roles.append({"name": name, "title": name[:40], "state": "unknown", "checks": [
                    {"id": "role", "title": "Role file", "state": "unknown", "detail": str(error)[:200]}]})
        system = run_role(SYSTEM, {})
        if "vm-host" in names:
            for check in system["checks"]:
                if check["id"] in ("memory", "load", "disk"):
                    check["always"] = True
        roles.append(phone_role(now))
        roles.append(system)
        status = {"schema": SCHEMA, "name": config["name"], "generated": int(now), "state": overall(roles), "roles": roles}
        saved = read_json(STATE / "alerts.json", {}) or {}
        outbox = {"last": int(saved.get("last", 0)), "items": list(saved.get("items", []))}
        memory = update_alerts(status, saved.get("checks", {}), outbox, now)
        devices = sorted(key[:12] for key, value in read_devices().items() if value.get("last_seen"))
        known = saved.get("devices", [])
        for device in devices:
            if device not in known:
                add_alert(outbox, "info", f"{config['name']}: a phone was connected",
                          "If this was not you, run on the server: sudo tarasec-server devices\n\n" + summary(status), now)
        # A test asked for from a phone goes the same way as a real alert. Only its time is read.
        asked, tested = read_web("test.json").get("at"), saved.get("tested", 0)
        if type(asked) is int and tested < asked <= now + 60:
            tested = asked
            add_alert(outbox, "action", f"{config['name']}: test alert", TEST_TEXT, now)
        write_json(STATE / "alerts.json", {**outbox, "checks": memory, "devices": devices, "tested": tested})
        write_json(STATE / "status.json", status)
    if config.get("report_to"):
        report_to_db(config["report_to"], status, now)
    return status


# ---- heartbeat to the DB server -------------------------------------------------------------------

# Status fields of full TaraSec servers that a special server never has.
NOT_APPLICABLE = ("knl", "lnk", "cron", "sshListen", "dmesgOk", "trfcOk", "sqlThrds", "sqlConns", "updates", "lstUp",
                  "upgrade", "cpu", "cpuWait", "dbScan", "rsyslog", "usr")


def db_heartbeat(status):
    """The minute status the DB server stores per server (script/statusReport.php).

    Same field names and formats as crontasks.pl on full TaraSec servers, so the
    DB server's load, disk, memory, restart and service dots work unchanged.
    "na" lists the fields of full TaraSec servers that do not apply here
    (tarakernel, taralink, the TaraSec database, ...): the DB server shows no
    dot for them. "checks" carries the roles' own checks, one dot each; the
    general Server checks are left out, as df/ld/mem/bootReq/srvcNtOk cover them.
    """
    disk = shutil.disk_usage("/")
    info = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    mem_total, mem_free = (int(info[k].split()[0]) for k in ("MemTotal", "MemAvailable"))
    failed = [line.split()[0] for line in command("systemctl", "list-units", "--failed", "--plain",
                                                  "--no-legend").splitlines() if line.split()]
    return {
        "role": "managed_server",
        "name": status["name"],
        "state": status["state"],
        "df": f"{disk.total // 1024}K {disk.used // 1024}K {disk.free // 1024}K",
        "ld": " ".join(f"{value:.2f}" for value in os.getloadavg()),
        "cpuCount": os.cpu_count() or 1,
        "mem": f"{mem_total - mem_free}K/{mem_total}K",
        "bootReq": 1 if Path("/run/reboot-required").exists() else 0,
        "srvcNtOk": ",".join(failed[:20]),
        "na": list(NOT_APPLICABLE),
        "checks": [{"role": role["title"], "title": check["title"], "state": check["state"], "detail": check["detail"]}
                   for role in status["roles"] if role["name"] != SYSTEM["name"] for check in role["checks"]][:60],
    }


def report_to_db(url, status, now):
    """Send the heartbeat. A failure is recorded and shown by "status"; it never stops the checks."""
    try:
        request = urllib.request.Request(url, data=json.dumps(db_heartbeat(status)).encode(), method="POST",
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=15) as response:
            answer = response.read(200).decode("utf-8", "replace").strip()
        result = {"at": int(now), "ok": answer == "ok", "detail": answer[:100] or "empty answer"}
    except urllib.error.HTTPError as error:
        answer = error.read(200).decode("utf-8", "replace").strip()
        result = {"at": int(now), "ok": False, "detail": f"HTTP {error.code}: {answer[:100]}"}
    except (OSError, ValueError) as error:
        result = {"at": int(now), "ok": False, "detail": f"{type(error).__name__}: {str(error)[:100]}"}
    write_json(STATE / "db_report.json", result)
    return result


# ---- web service ---------------------------------------------------------------------------------

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def proof(key, role, *parts):
    """Pairing proof. Both sides know the one-time code; neither sends it. See docs/MANAGED_SERVER.md."""
    return hmac.new(key.encode(), "\n".join(("tarasec-pair-v1", role) + parts).encode(), hashlib.sha256).hexdigest()


class Phones:
    """Pairing and device tokens. Only hashes are stored."""

    def __init__(self, config, pin):
        self.config, self.pin = config, pin
        self.lock = threading.Lock()
        self.bad = []

    def redeem(self, matches, now=None):
        """Use up the current code if matches(its hash) -> (device token, hash). None: not valid. False: too many attempts."""
        now = now or time.time()
        with self.lock:
            self.bad = [t for t in self.bad if now - t < PAIR_SECONDS]
            if len(self.bad) >= MAX_BAD_CODES:
                return False
            offer = read_json(STATE / "pairing.json", {}) or {}
            used = read_json(WEB / "used.json", "")
            digest = offer.get("code")
            if not (digest and offer.get("expires", 0) > now and digest != used and matches(digest)):
                self.bad.append(now)
                return None
            write_json(WEB / "used.json", digest, 0o600, group=False)
            token = secrets.token_urlsafe(32)
            devices = read_devices()
            devices[sha(token)] = {"created": int(now)}
            newest = sorted(devices.items(), key=lambda d: d[1].get("created", 0))[-MAX_DEVICES:]
            write_json(WEB / "devices.json", dict(newest), 0o600, group=False)
        return token, digest

    def pair(self, code, address, now=None):
        """Browser pairing: a code from "tarasec-server pair" -> app link for the address this phone used."""
        digest = sha(re.sub(r"[^A-Z2-7]", "", code.upper())[:40])
        result = self.redeem(lambda offered: hmac.compare_digest(digest, offered), now)
        if not result:
            return result
        token = result[0]
        return "tarasec://notifications/pair?" + urlencode({
            "url": f"https://{address}:{self.config['port']}/notifications",
            "token": token, "pin": self.pin, "name": self.config["name"]})

    def pair_app(self, nonce, sent, now=None):
        """Pairing inside the app. The proof covers the certificate the phone saw, so a server in between is refused."""
        if not (re.fullmatch(r"[0-9a-f]{32}", nonce) and re.fullmatch(r"[0-9a-f]{64}", sent)):
            return None
        result = self.redeem(lambda key: hmac.compare_digest(proof(key, "app", nonce, self.pin), sent), now)
        if not result:
            return result
        token, key = result
        name = self.config["name"]
        return {"token": token, "name": name, "proof": proof(key, "server", nonce, self.pin, token, name)}

    def authorized(self, header, now=None):
        """The device id of this phone, or None."""
        if not header.startswith("Bearer "):
            return None
        now = now or time.time()
        digest = sha(header[7:])
        with self.lock:
            devices = read_devices()
            if digest not in devices or digest in (read_json(STATE / "revoked.json", []) or []):
                return None
            if now - devices[digest].get("last_seen", 0) > 300:
                devices[digest]["last_seen"] = int(now)
                write_json(WEB / "devices.json", devices, 0o600, group=False)
        return digest

    def fetched(self, device, now=None):
        """Remember that this phone fetched its alerts, which opening the status page does not do."""
        now = int(now or time.time())
        with self.lock:
            devices = read_devices()
            if device in devices and now - devices[device].get("alerts_at", 0) > 60:
                devices[device]["alerts_at"] = now
                write_json(WEB / "devices.json", devices, 0o600, group=False)

    def ask_test(self, now=None):
        """Ask the collector for a test alert; False if one was asked for just now."""
        now = int(now or time.time())
        with self.lock:
            last = read_web("test.json").get("at", 0)
            if 0 <= now - last < TEST_SECONDS:
                return False
            write_json(WEB / "test.json", {"at": now}, 0o600, group=False)
        return True

    def save_key(self, device, key):
        """The phone's approval key. It has no effect until the owner allows it on the server."""
        if not valid_key(key):
            return False
        with self.lock:
            devices = read_devices()
            if device not in devices:
                return False
            devices[device]["key"] = key
            write_json(WEB / "devices.json", devices, 0o600, group=False)
        return True

    def save_decision(self, device, ask, choice, signature):
        """Passes a decision on to the root program, which checks the signature itself."""
        if not UUID.fullmatch(ask) or choice not in CHOICES or not 0 < len(signature) <= 200:
            return False
        open_asks = {a["id"] for a in current_operations().get("asks", [])}
        if ask not in open_asks:
            return False
        with self.lock:
            decisions = {k: v for k, v in read_web("decisions.json").items() if k in open_asks}
            decisions[ask] = {"device": device, "choice": choice, "signature": signature}
            write_json(WEB / "decisions.json", decisions, 0o600, group=False)
        return True


def current_status(now=None):
    now = now or time.time()
    status = read_json(STATE / "status.json")
    if not isinstance(status, dict):
        return None
    age = int(now) - int(status.get("generated", 0))
    # A time in the future means a wrong clock somewhere, which is not fresh either.
    return {**status, "age_seconds": max(0, age), "stale": age > STALE_SECONDS or age < -60}


def current_operations(now=None):
    """Cases and open questions. Mode "off" if the owner has not turned server operations on."""
    if (read_json(ETC / "config.json", {}) or {}).get("operations") is None:
        return {"schema": OPERATIONS_SCHEMA, "mode": "off", "cases": [], "asks": []}
    value = read_json(STATE / "operations.json")
    if not isinstance(value, dict):
        return {"schema": OPERATIONS_SCHEMA, "mode": "starting", "cases": [], "asks": []}
    age = int(now or time.time()) - int(value.get("generated", 0))
    return {**value, "stale": age > STALE_SECONDS or age < -60}


def feed(after):
    saved = read_json(STATE / "alerts.json", {}) or {}
    items = [item for item in saved.get("items", []) if item["id"] > after][-MAX_FEED:]
    return {"items": items, "latest": saved.get("last", 0)}


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect the TaraSec app</title>
<style>body{font:17px/1.5 system-ui,sans-serif;margin:0;padding:24px;background:#f5f7f8;color:#172126}
main{max-width:30rem;margin:auto}button,a.b{display:inline-block;font:inherit;font-weight:600;padding:12px 20px;border:0;
border-radius:8px;background:#16784b;color:#fff;text-decoration:none}input{font:inherit;padding:10px;width:100%%;
box-sizing:border-box;margin:8px 0 16px}</style></head><body><main><h1>%s</h1>%s</main></body></html>"""


def make_handler(phones, name):
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "tarasec-server", ""
        timeout = 15

        def log_message(self, form, *args):
            pass                                        # request lines can carry a pairing code

        def send(self, code, body, kind):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def json(self, code, value):
            self.send(code, json.dumps(value), "application/json")

        def page(self, code, body):
            self.send(code, PAGE % (html.escape(name), body), "text/html; charset=utf-8")

        def do_GET(self):
            url = urlsplit(self.path)
            query = parse_qs(url.query)
            if url.path == "/pair":
                # Opening the page does not use the code up: link previews open pages too.
                code = html.escape(query.get("code", [""])[0][:40], quote=True)
                self.page(200, '<p>Connect the TaraSec app on this phone to this server.</p><form method="post" '
                               f'action="/pair"><label>Code from the server<input name="code" value="{code}" '
                               'autocomplete="off"></label><button>Connect this phone</button></form>')
                return
            if url.path == "/server-info":
                # Lets the app recognise this kind of server from its address alone.
                self.json(200, {"schema": "tarasec.server_info.v1", "name": name})
                return
            if url.path not in ("/notifications", "/server-status", "/operations"):
                self.json(404, {"error": "Not found"})
                return
            device = phones.authorized(self.headers.get("Authorization", ""))
            if not device:
                self.json(401, {"error": "Unauthorized"})
                return
            if url.path == "/operations":
                allowed = (read_json(STATE / "approvers.json", {}) or {}).get(device)
                self.json(200, {**current_operations(), "allowed_key": key_code(allowed["key"]) if allowed else None})
                return
            status = current_status()
            if url.path == "/server-status":
                self.json(200, status) if status else self.json(503, {"error": "No status yet"})
                return
            try:
                after = max(0, int(query.get("after", ["0"])[0]))
            except ValueError:
                after = 0
            result = feed(after)
            # Silence must not look healthy: without fresh checks and news, the app shows an error.
            if not result["items"] and (status is None or status["stale"]):
                self.json(503, {"error": "The checks on this server have stopped"})
                return
            self.json(200, result)
            phones.fetched(device)

        def do_POST(self):
            if self.path not in ("/pair", "/pair-app", "/operations/key", "/operations/decision", "/test-alert"):
                self.json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if not 0 < length <= 1024:
                self.json(400, {"error": "Bad request size"})
                return
            form = parse_qs(self.rfile.read(length).decode("ascii", "replace"))
            if self.path == "/test-alert":
                if not phones.authorized(self.headers.get("Authorization", "")):
                    self.json(401, {"error": "Unauthorized"})
                elif phones.ask_test():
                    self.json(200, {"ok": True})
                else:
                    self.json(429, {"error": "A test alert was sent less than a minute ago"})
                return
            if self.path.startswith("/operations/"):
                device = phones.authorized(self.headers.get("Authorization", ""))
                if not device:
                    self.json(401, {"error": "Unauthorized"})
                elif self.path == "/operations/key":
                    saved = phones.save_key(device, form.get("key", [""])[0])
                    self.json(200 if saved else 400, {"ok": saved})
                else:
                    saved = phones.save_decision(device, *(form.get(k, [""])[0] for k in ("ask", "choice", "signature")))
                    self.json(200 if saved else 409, {"ok": saved})
                return
            if self.path == "/pair-app":
                result = phones.pair_app(form.get("nonce", [""])[0], form.get("proof", [""])[0])
                if result:
                    self.json(200, result)
                elif result is False:
                    self.json(429, {"error": "Too many wrong codes"})
                else:
                    self.json(403, {"error": "Code not valid"})
                return
            code = form.get("code", [""])[0]
            link = phones.pair(code, self.connection.getsockname()[0])
            if link is False:
                self.page(429, "<p>Too many wrong codes. Wait ten minutes and try again.</p>")
            elif link is None:
                self.page(403, "<p>This code is not valid or has been used. Make a new one on the server: "
                               "<b>sudo tarasec-server pair</b></p>")
            else:
                self.page(200, "<p>Ready. This button works on this phone only, and only now.</p>"
                               f'<p><a class="b" href="{html.escape(link, quote=True)}">Open in TaraSec app</a></p>')

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, context):
        super().__init__(address, handler)
        self.context = context
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        # The handshake runs here, so a silent client cannot block the others.
        try:
            request.settimeout(10)
            secure = self.context.wrap_socket(request, server_side=True)
        except (OSError, ValueError):
            self.shutdown_request(request)
            self.slots.release()
            return
        try:
            super().process_request_thread(secure, address)
        finally:
            self.slots.release()

    def handle_error(self, request, address):
        print(f"request failed: {type(sys.exc_info()[1]).__name__}", file=sys.stderr)


def certificate_pin():
    der = ssl.PEM_cert_to_DER_cert((ETC / "server.crt").read_text())
    return "sha256/" + base64.b64encode(hashlib.sha256(der).digest()).decode()


def make_server(config, address, phones):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(ETC / "server.crt", ETC / "server.key")
    return Server((check_bind(address), config["port"]), make_handler(phones, config["name"]), context)


def serve(config):
    """One listener per address. A missing one (VPN down, hotspot off) must not stop the others."""
    phones = Phones(config, certificate_pin())

    def listen(address):
        waiting = False
        while True:
            try:
                server = make_server(config, address, phones)
            except OSError as error:
                if not waiting:
                    print(f"{address} is not available yet ({error.strerror}); trying again", file=sys.stderr, flush=True)
                waiting = True
                time.sleep(10)
                continue
            waiting = False
            with server:
                server.serve_forever()
    threads = [threading.Thread(target=listen, args=(address,)) for address in config["bind"]]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


# ---- owner commands ------------------------------------------------------------------------------

def offer_pairing(now=None):
    code = base64.b32encode(secrets.token_bytes(10)).decode()          # 16 characters, 80 bits
    write_json(STATE / "pairing.json", {"code": sha(code), "expires": int((now or time.time()) + PAIR_SECONDS)})
    return "-".join(code[i:i + 4] for i in range(0, 16, 4))


def command_pair(args):
    config = load_config()
    code = offer_pairing()
    print("In the TaraSec app: My units, Add a unit or server. Enter an address the phone can reach, then the code:")
    for address in config["bind"]:
        print(f"  Address  {address}" + ("" if config["port"] == DEFAULT_PORT else f":{config['port']}"))
    print(f"  Code     {code}")
    urls = [f"https://{address}:{config['port']}/pair?code={code}" for address in config["bind"]]
    print("\nOlder app version: open this on the phone instead, accept the certificate warning, then press")
    print("Connect this phone and Open in TaraSec app:")
    for url in urls:
        print(f"  {url}")
    if shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "ANSIUTF8", urls[0]], check=False)
        print("The QR code is for the first address.")
    print("\nThe code works once, for 10 minutes. The app keeps using the address you choose.")


def command_devices(args):
    revoked = read_json(STATE / "revoked.json", []) or []
    rows = [(k, v) for k, v in read_devices().items() if k not in revoked]
    approvers = read_json(STATE / "approvers.json", {}) or {}
    for key, value in rows:
        created, seen, fetched = (time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if isinstance(t, int) and t else "never"
                         for t in (value.get("created"), value.get("last_seen"), value.get("alerts_at")))
        print(f"{key[:12]}  paired {created}  last seen {seen}  fetched alerts {fetched}" + ("  may approve repairs" if key in approvers else ""))
    if not rows:
        print("No phones are connected. Connect one with: sudo tarasec-server pair")


def command_notify(args):
    load_config()
    print(f"queued as alert {notify(args.level, args.title, args.text)}")


def command_revoke(args):
    matches = [key for key in read_devices() if key.startswith(args.device)]
    if len(args.device) < 6 or len(matches) != 1:
        raise ConfigError("give the id of one phone from: sudo tarasec-server devices")
    write_json(STATE / "revoked.json", sorted(set(read_json(STATE / "revoked.json", []) or []) | set(matches)))
    approvers = read_json(STATE / "approvers.json", {}) or {}
    if approvers.pop(matches[0], None):
        write_json(STATE / "approvers.json", approvers)
    print("This phone can no longer connect or approve repairs.")


def command_allow(args):
    """The owner types the code from the phone, so the web service cannot slip in a key of its own."""
    typed = re.sub(r"[^A-Z2-7]", "", args.code.upper())
    revoked = read_json(STATE / "revoked.json", []) or []
    for device, value in read_devices().items():
        key = value.get("key")
        if device not in revoked and valid_key(key) and key_code(key).replace("-", "") == typed:
            approvers = read_json(STATE / "approvers.json", {}) or {}
            approvers[device] = {"key": key, "allowed": int(time.time())}
            write_json(STATE / "approvers.json", approvers)
            print(f"Phone {device[:12]} may now approve repairs on this server.")
            return
    raise ConfigError("no connected phone has this code; open the server in the app and use the code shown there")


def command_operations(args):
    config = load_config()
    if args.mode:
        if args.mode == "off":
            config.pop("operations", None)
        else:
            config["operations"] = args.mode
        write_json(ETC / "config.json", config)
        timer = "tarasec-server-operations.timer"
        action = ["disable", "--now", timer] if args.mode == "off" else ["enable", "--now", timer]
        if subprocess.run(["systemctl", *action]).returncode:
            raise ConfigError(f"could not change {timer}")
        if args.mode == "off":
            (STATE / "operations.json").unlink(missing_ok=True)
    print({None: "Server operations are off.",
           "inspect": "Server operations: inspect. Problems and suggested repairs are shown; nothing is changed.",
           "approve": "Server operations: approve. A repair runs only after you approve it on an allowed phone.",
           "auto": "Server operations: auto. The server runs repairs from its fixed list by itself and tells you; "
                   "restarting the whole server still waits for your approval on an allowed phone.",
           }[config.get("operations")])
    for case in current_operations().get("cases", []):
        if case["status"] == "open":
            print(f"  {case['title']} ({case['detail']})")


def command_status(args):
    status = current_status()
    if status is None:
        raise ConfigError("no status yet")
    if args.json:
        print(json.dumps(status, indent=1))
    else:
        print(f"{status['name']}: {status['state'].upper()}"
              + (f" - STALE, {status['age_seconds']} s old" if status["stale"] else ""))
        print(summary(status))
        config = read_json(ETC / "config.json", {}) or {}
        if config.get("report_to"):
            report = read_json(STATE / "db_report.json") or {}
            age = int(time.time()) - int(report.get("at", 0))
            print(f"DB server report: " + (("OK" if report.get("ok") else "FAILED") + f" ({report.get('detail')}, {age} s ago)"
                                           if report else "not sent yet"))


def command_roles(args):
    for role in all_roles():
        print(f"{role['name']:14} {role['title']} - {role.get('description', '')}")
        if role.get("requires"):
            print(f"    includes {', '.join(role['requires'])}")
        for key, spec in role.get("settings", {}).items():
            if "from" in spec:
                continue
            print(f"    {role['name']}.{key}: {spec['help']}" + (f" (default {spec['default']})" if "default" in spec else ""))


def command_configure(args):
    config = configure(args.name, args.bind, args.port, args.role, args.set, args.unset, args.report_to)
    print(f"{config['name']}: {', '.join(config['roles'])} on {', '.join(config['bind'])} port {config['port']}")


def main():
    parser = argparse.ArgumentParser(prog="tarasec-server", description="Status of this server for the TaraSec app")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("collect", "run the checks once"), ("serve", "run the web service"),
                       ("pair", "connect a phone"), ("devices", "list connected phones"), ("roles", "list the roles")):
        sub.add_parser(name, help=text)
    sub.add_parser("status", help="show the latest status").add_argument("--json", action="store_true")
    p = sub.add_parser("notify", help="send a message to the connected phones")
    p.add_argument("level", choices=LEVELS)
    p.add_argument("title")
    p.add_argument("text", nargs="?", default="")
    sub.add_parser("revoke", help="disconnect a phone").add_argument("device")
    sub.add_parser("allow", help="let a phone approve repairs").add_argument("code", help="shown in the app")
    sub.add_parser("operations", help="show or set the mode of server operations").add_argument(
        "mode", nargs="?", choices=("off", "inspect", "approve", "auto"))
    p = sub.add_parser("configure", help="used by setup_managed_server.sh")
    for option in ("--name", "--port", "--report-to"):
        p.add_argument(option)
    for option in ("--bind", "--role", "--set", "--unset"):
        p.add_argument(option, action="append", default=[])
    args = parser.parse_args()
    try:
        if args.command == "collect":
            print(f"state: {collect()['state']}")
        elif args.command == "serve":
            serve(load_config())
        else:
            globals()["command_" + args.command](args)
    except ConfigError as error:
        sys.exit(f"tarasec-server: {error}")
    except PermissionError:
        sys.exit("tarasec-server: run this with sudo")


if __name__ == "__main__":
    main()
