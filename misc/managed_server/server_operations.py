#!/usr/bin/python3
"""Server operations for a special server (one that does not run TaraSec).

Runs as root every minute, without network input:
  1. turns problems (failed services, failing checks, full disk, pending restart) into cases
  2. suggests a repair from the fixed list in this file; nothing else can ever be run
  3. in mode "approve", runs a suggested repair after the owner approved it on their phone;
     in mode "auto", runs it by itself (restarting the whole server still waits for the owner)
  4. closes a case only when a fresh check no longer finds the problem

The web service is not trusted: it can pass on a decision, but each decision is signed by a
key in the phone, and only keys the owner allowed on this server are accepted.
"""

import base64
import fcntl
import hashlib
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import managed_server as ms                                                              # noqa: E402

OPS = Path(os.environ.get("TARASEC_SERVER_OPS", "/var/lib/tarasec-server-operations"))     # root only
MODES = ("inspect", "approve", "auto")
SETTLE_SECONDS = 120            # a problem must last this long before a repair is suggested
ASK_SECONDS = 24 * 3600
DECLINED_SECONDS = 24 * 3600
VERIFY_SECONDS = 180            # time for the checks to notice a repair before it counts as unsuccessful
MAX_ATTEMPTS = 3                # per case and day; after that a person has to look
RUN_SECONDS = 180
KEEP_SOLVED = 7 * 86400
MAX_CASES = 100
MB = 1000 * 1000


# ---- finding problems ----------------------------------------------------------------------------

def failed_units():
    """Failed services, or None if systemd could not be asked."""
    result = run(["/usr/bin/systemctl", "list-units", "--failed", "--plain", "--no-legend", "--type=service"], 20)
    if result["exit_code"] != 0:
        return None
    names = [line.split()[0] for line in result["output"].splitlines() if line.split()]
    return [name for name in names if ms.UNIT.fullmatch(name) and not name.startswith("-")]


def role_units(config):
    """{(role, check id): service} for the checks that watch a service."""
    found = {}
    for name in ms.expand_roles(config["roles"]):
        role = ms.load_role(name)
        for check in role["checks"]:
            filled = ms.fill(check, role, config.get("settings", {})) if check["kind"] == "unit" else None
            if filled and ms.UNIT.fullmatch(filled["unit"]) and not filled["unit"].startswith("-"):
                unit = filled["unit"]
                found[(name, check["id"])] = unit if re.search(r"\.[a-z]+$", unit) else unit + ".service"
    return found


def observe(config, status, failed):
    """(problems, unsure): what is wrong now, and the keys whose check gave no answer."""
    problems, unsure = {}, set()
    if failed is not None:
        for unit in failed:
            problems["service:" + unit] = {"title": f"Service {unit} has failed", "detail": "systemd reports it as failed"}
    fresh = status is not None and not status["stale"]
    if fresh:
        try:
            units = role_units(config)
        except ms.ConfigError:
            units = {}
        for role in status["roles"]:
            for check in role["checks"]:
                if (role["name"], check["id"]) == ("system", "failed_units"):
                    continue                            # each service has its own case above
                unit = units.get((role["name"], check["id"]))
                key = "service:" + unit if unit else f"check:{role['name']}.{check['id']}"
                if check["state"] == "unknown":
                    unsure.add(key)
                    continue
                if check["state"] in ("warn", "fail"):
                    problems.setdefault(key, {"title": f"{role['title']}: {check['title']}", "detail": check["detail"]})
    return problems, unsure


def is_gone(key, problems, unsure, fresh, failed, watched):
    """Whether this run looked for the problem and did not find it. Missing evidence never closes a case."""
    if key in problems or key in unsure:
        return False
    if key.startswith("service:") and failed is None:
        return False
    return fresh or (key.startswith("service:") and key not in watched)


# ---- the fixed list of repairs -------------------------------------------------------------------

def tree_size(path, pattern="*"):
    total = 0
    for item in Path(path).glob(pattern):
        try:
            total += item.stat().st_size if item.is_file() and not item.is_symlink() else 0
        except OSError:
            pass
    return total


def installed(unit):
    result = run(["/usr/bin/systemctl", "show", "--property=LoadState", "--value", unit], 10)
    return result["exit_code"] == 0 and result["output"].strip() == "loaded"


def repairs(key):
    """Suggested repairs for a case, most useful first. No text from outside this file becomes a command."""
    kind, _, name = key.partition(":")
    if kind == "service":
        return [] if not installed(name) else [{"title": f"Restart {name}", "argv": ["/usr/bin/systemctl", "restart", name],
                 "effect": "The service is stopped if it runs, and started again. Its users notice a short break."}]
    if key == "check:system.reboot":
        # Takes every service on the server down for minutes: the owner chooses when, also in mode "auto".
        return [{"title": "Restart the server", "argv": ["/usr/bin/systemctl", "reboot"], "owner": True,
                 "effect": "Everything on this server is unavailable for a few minutes. If it does not come back, "
                           "you need its console."}]
    if key == "check:system.disk":
        found = []
        packages = tree_size("/var/cache/apt/archives", "*.deb")
        if packages > 100 * MB and os.access("/usr/bin/apt-get", os.X_OK):
            found.append({"title": "Delete downloaded package files", "argv": ["/usr/bin/apt-get", "clean"],
                          "effect": f"Frees about {packages // MB} MB. They are downloaded again if needed."})
        journal = tree_size("/var/log/journal", "*/*")
        if journal > 700 * MB:
            found.append({"title": "Delete the oldest system logs", "argv": ["/usr/bin/journalctl", "--vacuum-size=500M"],
                          "effect": f"Frees about {(journal - 500 * MB) // MB} MB. The deleted log entries cannot be restored."})
        return found
    return []


def argv_hash(argv):
    return hashlib.sha256(b"".join(part.encode() + b"\0" for part in argv)).hexdigest()


# ---- running and deciding ------------------------------------------------------------------------

def run(argv, timeout):
    """No shell and no input. Only the start of the output is read, and it is not stored."""
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except OSError:
        return {"exit_code": 127, "output": ""}
    kept = bytearray()

    def drain():
        for chunk in iter(lambda: process.stdout.read(4096), b""):
            kept.extend(chunk[:max(0, 65536 - len(kept))])
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        code = process.wait(timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        code = 124
    reader.join(2)
    if not reader.is_alive():                           # a program left in the background may still hold it
        process.stdout.close()
    return {"exit_code": code, "output": bytes(kept).decode("utf-8", "replace")}


def signed_by(key, text, signature):
    """Whether this P-256 key (base64 SPKI) made this signature."""
    try:
        if not ms.valid_key(key):
            return False
        raw = base64.b64decode(signature, validate=True)
    except (ValueError, TypeError):
        return False
    with tempfile.TemporaryDirectory(dir=OPS) as directory:
        base = Path(directory)
        (base / "key.pem").write_text(f"-----BEGIN PUBLIC KEY-----\n{key}\n-----END PUBLIC KEY-----\n")
        (base / "signature").write_bytes(raw)
        (base / "text").write_bytes(text.encode())
        return run(["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(base / "key.pem"), "-signature",
                    str(base / "signature"), str(base / "text")], 10)["exit_code"] == 0


def accepted(ask, decision, pin, approvers, revoked):
    """The owner's choice, or None. [decision] comes from the untrusted web service."""
    if not isinstance(decision, dict) or decision.get("choice") not in ms.CHOICES:
        return None
    device = decision.get("device")
    approver = approvers.get(device) if isinstance(device, str) else None
    if not approver or device in revoked:
        return None
    text = ms.decision_text(pin, ask["id"], argv_hash(ask["argv"]), decision["choice"])
    return decision["choice"] if signed_by(approver["key"], text, decision.get("signature")) else None


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def tick(config, now=None, notify=None, execute=run):
    now = now or time.time()
    notify = notify or announce
    mode = config.get("operations")
    if mode not in MODES:
        return None
    path = OPS / "state.json"
    state = ms.read_json(path, {}) or {}
    cases, asks = state.setdefault("cases", {}), state.setdefault("asks", {})

    def save():
        ms.write_json(path, state, 0o600, group=False)

    def attempt(key, ask, outcome, code=None):
        case = cases.get(key)
        if case is not None:
            case["attempts"] = (case.get("attempts", []) + [
                {"at": int(now), "title": ask["title"], "outcome": outcome, "exit_code": code}])[-10:]
        print(f"{key}: {ask['title']}: {outcome}" + ("" if code is None else f" (exit {code})"), flush=True)

    def repair(key, ask, automatic=False):
        case = cases[key]
        state["running"] = {"key": key, "ask": ask, "boot": boot_id()}
        save()                                          # before running, so that a crash cannot run it twice
        code = execute(ask["argv"], RUN_SECONDS)["exit_code"]
        state.pop("running")
        attempt(key, ask, "done" if code == 0 else "failed", code)
        case["ran"] = int(now)
        if code != 0:
            notify(f"{ask['title']} did not work", f"{case['title']}. The command ended with code {code}.", now)
        elif automatic:
            notify(f"Repaired: {ask['title']}", f"{case['title']} ({case['detail']}). The server did this by itself; "
                   "the case closes when a fresh check no longer finds the problem.", now)

    # A repair that was running when this program or the server stopped is never repeated by itself.
    running = state.pop("running", None)
    if running:
        restarted = running["ask"]["argv"][-1] == "reboot" and running["boot"] != boot_id()
        attempt(running["key"], running["ask"], "done" if restarted else "interrupted")
        if running["key"] in cases:
            cases[running["key"]]["ran"] = int(now)

    failed = failed_units()
    status = ms.current_status(now)
    problems, unsure = observe(config, status, failed)
    fresh = status is not None and not status["stale"]
    try:
        watched = {"service:" + unit for unit in role_units(config).values()}
    except ms.ConfigError:
        watched = set(cases)
    for key, problem in problems.items():
        case = cases.get(key)
        if case is None or case["status"] == "solved":
            # What the owner decided and what was tried still counts if the problem comes back.
            old = case or {}
            case = cases[key] = {"opened": int(now), **{k: old[k] for k in (
                "attempts", "never", "declined", "announced", "ran") if k in old}}
        case.update(problem, status="open", last_seen=int(now), solved=None)
    for key, case in list(cases.items()):
        if case["status"] == "open" and is_gone(key, problems, unsure, fresh, failed, watched):
            case.update(status="solved", solved=int(now))
            print(f"{key}: solved", flush=True)
        if case["status"] == "solved" and now - case["solved"] > KEEP_SOLVED and not case.get("never"):
            del cases[key]
    for key in sorted(cases, key=lambda k: (cases[k]["status"] == "open", cases[k]["last_seen"]))[:-MAX_CASES]:
        del cases[key]

    for ask_id, ask in list(asks.items()):
        case = cases.get(ask["key"])
        if mode == "inspect" or case is None or case["status"] != "open" or now >= ask["expires"]:
            del asks[ask_id]

    decisions = ms.read_web("decisions.json") if asks else {}
    approvers = ms.read_json(ms.STATE / "approvers.json", {}) or {}
    revoked = ms.read_json(ms.STATE / "revoked.json", []) or []
    pin = ms.certificate_pin() if decisions else ""
    for ask_id, ask in list(asks.items()):
        choice = accepted(ask, decisions.get(ask_id), pin, approvers, revoked)
        # The problem must be there now, not only when the owner was asked.
        if choice is None or ask["key"] not in problems:
            continue
        del asks[ask_id]
        case = cases[ask["key"]]
        if choice == "no":
            case["declined"] = {**case.get("declined", {}), ask["hash"]: int(now)}
            attempt(ask["key"], ask, "declined")
        elif choice == "never":
            case["never"] = sorted({*case.get("never", []), ask["hash"]})
            attempt(ask["key"], ask, "never")
        else:
            repair(ask["key"], ask)
        save()

    for key, case in cases.items():
        if case["status"] != "open":
            continue
        case["suggestions"], case["needs_person"] = [], False
        tried = [a for a in case.get("attempts", []) if a["outcome"] in ("done", "failed", "interrupted")
                 and now - a["at"] < 86400]
        options = [o for o in repairs(key) if argv_hash(o["argv"]) not in case.get("never", [])]
        if not options or len(tried) >= MAX_ATTEMPTS:
            case["needs_person"] = True
            continue
        case["suggestions"] = [o["title"] for o in options]
        if mode == "inspect" or now - case["opened"] < SETTLE_SECONDS or now - case.get("ran", 0) < VERIFY_SECONDS:
            continue
        if mode == "auto":
            # One repair per round, then a fresh check. Untried repairs first, so a second one gets its turn.
            own = [o for o in options if not o.get("owner")]
            done = {a["title"] for a in tried}
            own.sort(key=lambda o: o["title"] in done)
            if own:
                repair(key, {"title": own[0]["title"], "argv": own[0]["argv"]}, automatic=True)
                save()
                continue
        for option in options:
            digest = argv_hash(option["argv"])
            if (now - case.get("declined", {}).get(digest, 0) < DECLINED_SECONDS
                    or any(a["key"] == key and a["hash"] == digest for a in asks.values())):
                continue
            ask_id = str(uuid.uuid4())
            asks[ask_id] = {"id": ask_id, "key": key, "hash": digest, **option,
                            "created": int(now), "expires": int(now + ASK_SECONDS)}
            if now - case.get("announced", {}).get(digest, 0) >= ASK_SECONDS:
                case["announced"] = {**case.get("announced", {}), digest: int(now)}
                notify(f"Approve a repair: {option['title']}", f"{case['title']} ({case['detail']}). "
                       "Open this server under My units to approve or refuse it.", now)
    save()
    publish(mode, cases, asks, now)
    return state


def publish(mode, cases, asks, now):
    """What phones may see: cases and commands, never command output."""
    shown = sorted(cases.items(), key=lambda item: (item[1]["status"] != "open", -item[1]["last_seen"]))[:40]
    ms.write_json(ms.STATE / "operations.json", {
        "schema": ms.OPERATIONS_SCHEMA, "mode": mode, "generated": int(now),
        "cases": [{"key": key, **{k: case.get(k) for k in ("title", "detail", "status", "opened", "solved")},
                   "needs_person": case["status"] == "open" and bool(case.get("needs_person")),
                   "suggestions": case.get("suggestions", []) if case["status"] == "open" else [],
                   "attempts": case.get("attempts", [])[-5:]} for key, case in shown],
        "asks": [{k: ask[k] for k in ("id", "key", "title", "argv", "effect", "created", "expires")}
                 for ask in sorted(asks.values(), key=lambda a: a["created"])][:40]})


def announce(title, text, now):
    """Adds to the same list as the status alerts."""
    with open(ms.STATE / ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        saved = ms.read_json(ms.STATE / "alerts.json", {}) or {}
        saved = {**saved, "last": int(saved.get("last", 0)), "items": list(saved.get("items", []))}
        ms.add_alert(saved, "action", f"{ms.load_config()['name']}: {title}", text, now)
        ms.write_json(ms.STATE / "alerts.json", saved)


def main():
    OPS.mkdir(mode=0o700, exist_ok=True)
    with open(OPS / ".lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        tick(ms.load_config())


if __name__ == "__main__":
    try:
        main()
    except ms.ConfigError as error:
        sys.exit(f"tarasec-server operations: {error}")
