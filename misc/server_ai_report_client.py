#!/usr/bin/env python3
"""Submit a server maintenance report and print advisory results as they arrive.

When the dispatcher asks for a diagnostic, the request is queued for the
operations worker, which applies the owner's command rules (run, ask in
Gatekeeper -> Commands, or never). Finished results are returned to the
dispatcher on the next run, and its next answer is printed. This client never
runs a command itself.

The dispatcher runs model calls one at a time, grouped by topic, so a report
can wait in its queue. If --wait runs out first, the report ID is saved and
polled again on the next run, and the client exits with status 75
(temporary failure). Status 1 means a topic failed or the request was refused.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

EVIDENCE_DIR = Path("/var/lib/tarasec-operations/report-evidence")
KEEP_SECONDS = 7 * 86400
PENDING_SECONDS = 86400
MAX_ARGS, MAX_ARG_CHARS = 8, 256
EXIT_PENDING = 75


class StillQueued(Exception):
    """The wait ran out while the dispatcher still had topics queued or running."""
ID = re.compile(r"[a-f0-9]{32}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def local_report(mount):
    mount = str(Path(mount).resolve(strict=True))
    disk = shutil.disk_usage(mount)
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("MemTotal", "MemAvailable"):
            memory[name] = int(value.split()[0]) * 1024
    return {
        "topics": {
            "disk": {
                "path": mount,
                "total_bytes": disk.total,
                "used_bytes": disk.used,
                "available_bytes": disk.free,
                "total_gib": round(disk.total / 2**30, 2),
                "available_gib": round(disk.free / 2**30, 2),
                "used_percent": round(100 * disk.used / (disk.used + disk.free), 2) if disk.used + disk.free else None,
            },
            "memory": {
                "total_bytes": memory["MemTotal"],
                "available_bytes": memory["MemAvailable"],
                "total_gib": round(memory["MemTotal"] / 2**30, 2),
                "available_gib": round(memory["MemAvailable"] / 2**30, 2),
                "available_percent": round(100 * memory["MemAvailable"] / memory["MemTotal"], 2),
            },
        },
    }


def make_caller(base_url, node, token, wait, opener=None):
    url = urlsplit(base_url)
    loopback = url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
    if (not (url.scheme == "https" or loopback) or not url.hostname
            or url.username or url.password or url.query or url.fragment):
        raise ValueError("Use HTTPS or a local loopback HTTP URL.")
    if not node or not token or wait <= 0:
        raise ValueError("Node, token and positive wait time are required.")
    opener = opener or build_opener(NoRedirect())
    deadline = time.monotonic() + wait

    def call(path, body=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out waiting for report results")
        request = Request(
            base_url.rstrip("/") + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "X-Node-ID": node,
                "Authorization": "Bearer " + token,
            },
        )
        with opener.open(request, timeout=min(15, remaining)) as response:
            data = response.read(262145)
        if len(data) > 262144:
            raise ValueError("Dispatcher response too large")
        return json.loads(data) if data.strip() else {}

    call.remaining = lambda: deadline - time.monotonic()
    return call


def secure_base(base):
    """Create the evidence folder root-only. Its parent is left as it is."""
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(base, 0o700)


def _write(path, value):
    # Root only: requests and command output stay on the node until returned.
    # Only the file's own folder is tightened; callers create the evidence
    # folder itself with secure_base(). Never touch anything above it.
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(value, handle)
    os.replace(tmp, path)


def diagnostic_id(report_id, topic, diagnostic):
    """The dispatcher's id, or a stable one derived from the request."""
    given = diagnostic.get("id")
    if isinstance(given, str) and ID.fullmatch(given):
        return given
    seed = json.dumps([report_id, topic, diagnostic.get("argv")], sort_keys=True)
    return hashlib.sha256(seed.encode()).hexdigest()[:32]


def queue_diagnostic(report_id, topic, diagnostic, base=EVIDENCE_DIR, emit=print):
    """Hand a requested diagnostic to the operations worker. Never runs it."""
    if not isinstance(diagnostic, dict) or not isinstance(diagnostic.get("argv"), list):
        return None
    argv = diagnostic["argv"]
    if len(argv) > MAX_ARGS or any(not isinstance(a, str) or len(a) > MAX_ARG_CHARS for a in argv):
        # A shortened command would differ from the request, and the dispatcher
        # would refuse its evidence. Refuse the request whole instead.
        emit({"report_id": report_id, "topic": topic, "diagnostic_ignored": diagnostic.get("id"),
              "reason": f"command exceeds {MAX_ARGS} arguments of {MAX_ARG_CHARS} characters"})
        return None
    ident = diagnostic_id(report_id, topic, diagnostic)
    for folder in ("requests", "results", "sent"):
        if (base / folder / (ident + ".json")).exists():
            return ident
    reason = diagnostic.get("reason") if isinstance(diagnostic.get("reason"), str) else ""
    secure_base(base)
    _write(base / "requests" / (ident + ".json"), {
        "report_id": report_id, "topic": topic, "diagnostic_id": ident,
        "argv": list(argv), "reason": reason[:500],
        "dispatcher_id": diagnostic.get("id") == ident, "received_at": time.time()})
    emit({"report_id": report_id, "topic": topic, "diagnostic_queued": ident,
          "note": "the operations worker applies the owner's command rules"})
    return ident


def submit_results(call, base=EVIDENCE_DIR, emit=print, now=None):
    """Return finished diagnostics to the dispatcher. Returns {report_id: {topics}} accepted."""
    now = time.time() if now is None else now
    accepted = {}
    folder = base / "results"
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            result = json.loads(path.read_text())
        except (OSError, ValueError):
            path.unlink()
            continue
        if now - result.get("finished_at", now) > KEEP_SECONDS:
            path.unlink()
            emit({"diagnostic_dropped": result.get("diagnostic_id"), "reason": "not accepted within 7 days"})
            continue
        report_id = result.get("report_id")
        if not isinstance(report_id, str) or not ID.fullmatch(report_id):
            path.unlink()
            continue
        body = {k: result[k] for k in ("topic", "diagnostic_id", "status", "argv", "exit_code", "output", "truncated")
                if k in result}
        try:
            call("/reports/" + report_id + "/evidence", body)
        except HTTPError as exc:
            if exc.code in (404, 405):
                emit({"diagnostic_waiting": result.get("diagnostic_id"), "status": result.get("status"),
                      "reason": "dispatcher has no evidence endpoint yet (HTTP %d)" % exc.code})
                break  # same answer for the rest; keep them for a later run
            emit({"diagnostic_rejected": result.get("diagnostic_id"), "http": exc.code})
            if 400 <= exc.code < 500:
                path.unlink()  # the dispatcher will not take it; do not resend forever
            continue
        (base / "sent").mkdir(mode=0o700, parents=True, exist_ok=True)
        os.replace(path, base / "sent" / path.name)
        emit({"diagnostic_returned": result.get("diagnostic_id"), "status": result.get("status"),
              "report_id": report_id, "topic": result.get("topic")})
        accepted.setdefault(report_id, set()).add(result.get("topic"))
    sent = base / "sent"
    for path in sent.glob("*.json") if sent.is_dir() else []:
        if now - path.stat().st_mtime > KEEP_SECONDS:
            path.unlink()
    return accepted


def remember_pending(base, report_id, topics):
    secure_base(base)
    _write(base / "pending" / (report_id + ".json"),
           {"report_id": report_id, "topics": sorted(topics), "saved_at": time.time()})


def forget_pending(base, report_id):
    try:
        (base / "pending" / (report_id + ".json")).unlink()
    except FileNotFoundError:
        pass


def pending_reports(base, emit=print, now=None):
    """Reports a previous run left waiting in the dispatcher queue."""
    now = time.time() if now is None else now
    found = {}
    folder = base / "pending"
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            entry = json.loads(path.read_text())
            report_id, topics = entry["report_id"], set(entry["topics"])
            if not ID.fullmatch(report_id) or path.stem != report_id or not topics:
                raise ValueError
        except (OSError, ValueError, TypeError, KeyError):
            path.unlink()
            continue
        if now - entry.get("saved_at", now) > PENDING_SECONDS:
            path.unlink()
            emit({"report_dropped": report_id, "reason": "no result within one day"})
            continue
        found[report_id] = topics
    return found


def poll(call, report_id, topics, emit=print, base=EVIDENCE_DIR, expected=None):
    """Print each topic's result when done; queue any diagnostic it asks for.

    Raises StillQueued, after saving the report for the next run, if the wait
    runs out first. Waiting in the dispatcher queue is normal.
    """
    completed = set()
    failed = False
    delay = 1
    while completed != topics:
        try:
            results = call("/reports/" + report_id)["results"]
        except TimeoutError:
            remember_pending(base, report_id, topics - completed)
            emit({"report_pending": report_id, "topics": sorted(topics - completed),
                  "note": "still queued at the dispatcher; the next run collects the result"})
            raise StillQueued(report_id)
        if expected is not None and set(results) != expected:
            raise ValueError("Dispatcher returned unexpected topics")
        for topic in topics - completed:
            result = results.get(topic)
            if not isinstance(result, dict) or result.get("status") not in ("done", "failed"):
                continue
            emit({"report_id": report_id, "topic": topic, "result": result})
            completed.add(topic)
            failed = failed or result["status"] == "failed"
            if result["status"] == "done" and result.get("diagnostic"):
                queue_diagnostic(report_id, topic, result["diagnostic"], base, emit)
        if completed != topics:
            # Back off gently: the queue serves one model call at a time.
            time.sleep(max(0, min(delay, call.remaining())))
            delay = min(10, delay * 2)
    forget_pending(base, report_id)
    return failed


def submit_and_poll(base_url, node, token, report, wait, emit=print, opener=None, base=EVIDENCE_DIR):
    call = make_caller(base_url, node, token, wait, opener)
    failed = False
    # Reports left queued by an earlier run, then results of earlier
    # diagnostics, then the dispatcher's answer to this report.
    earlier = pending_reports(base, emit)
    for report_id, topics in submit_results(call, base, emit).items():
        earlier.setdefault(report_id, set()).update(topics)
    try:
        for report_id, topics in earlier.items():
            try:
                failed = poll(call, report_id, topics, emit, base) or failed
            except HTTPError as exc:
                if exc.code != 404:
                    raise
                forget_pending(base, report_id)
                emit({"report_dropped": report_id, "reason": "the dispatcher no longer holds it"})
        report_id = call("/reports", report)["report_id"]
    except StillQueued:
        emit({"report_not_submitted": True, "reason": "earlier reports used the wait; measure again next run"})
        return EXIT_PENDING
    except HTTPError as exc:
        if exc.code != 503:
            raise
        emit({"report_not_submitted": True, "reason": "the dispatcher queue is full; try again later"})
        return EXIT_PENDING
    if not isinstance(report_id, str) or not re.fullmatch(r"[a-f0-9]{32}", report_id):
        raise ValueError("Invalid report ID")
    emit({"report_id": report_id})
    topics = set(report["topics"])
    try:
        failed = poll(call, report_id, topics, emit, base, expected=topics) or failed
    except StillQueued:
        return EXIT_PENDING
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Dispatcher base URL")
    parser.add_argument("--node", required=True, help="Configured TaraSec node ID")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--report", type=Path, help="Tagged JSON report to submit")
    source.add_argument("--local", action="store_true", help="Measure Linux disk and memory")
    parser.add_argument("--mount", default="/", help="Path to measure with --local")
    parser.add_argument("--wait", type=int, default=300,
                        help="Seconds to wait for results; unfinished reports are collected next run")
    args = parser.parse_args()
    try:
        report = local_report(args.mount) if args.local else json.loads(args.report.read_text())
        return submit_and_poll(
            args.url, args.node, os.environ.get("SERVER_AI_NODE_TOKEN"), report, args.wait,
            emit=lambda value: print(json.dumps(value), flush=True),
        )
    except HTTPError as exc:
        print(f"Dispatcher HTTP error: {exc.code}", file=sys.stderr)
    except (URLError, OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Report failed: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
