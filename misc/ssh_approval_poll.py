#!/usr/bin/env python3
"""Poll approved jobs without collecting evidence or calling an AI model."""
import os
import re
import subprocess
import time
import agent_approval_worker as worker
import ssh_google_window as window

def recover_elapsed_timer():
    """Only rearm an enabled, still-active timer with no future trigger."""
    timer = "tarasec-agent-approvals.timer"
    try:
        try:
            if time.time() - os.stat(worker.STATUS_PATH).st_mtime < 180:
                return
        except FileNotFoundError:
            pass
        result = subprocess.run(
            ["systemctl", "show", timer, "-p", "SubState", "-p", "UnitFileState"],
            capture_output=True, text=True, timeout=2, check=True)
        fields = result.stdout.splitlines()
        if "SubState=elapsed" in fields and "UnitFileState=enabled" in fields:
            subprocess.run(["systemctl", "--no-block", "try-restart", timer],
                           timeout=2, check=True)
            print("Requested recovery of elapsed approval timer")
    except (OSError, subprocess.SubprocessError):
        print("Approval timer check unavailable")


def poll_once():
    if os.geteuid() != 0:
        raise RuntimeError("Run as root")
    if not worker.enabled("SSH_GOOGLE_REOPEN_ENABLED"):
        return
    with open(worker.TOKEN_PATH, encoding="ascii") as source:
        token = source.read().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", token):
        raise RuntimeError("Invalid node token")
    job = worker.api("poll", {}, token).get("job")
    if not job:
        return
    success = False
    try:
        success = worker.execute_approved_job(job)
    finally:
        worker.report_approved_result(job, success, token)
    print("Approved operation completed" if success else "Approved operation failed")

if __name__ == "__main__":
    try:
        poll_once()
    finally:
        recover_elapsed_timer()

