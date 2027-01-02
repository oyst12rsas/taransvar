#!/usr/bin/env python3
"""TaraSec node manager: assessment, reporting and tightly bounded actions."""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import ssh_security_evidence
import local_manager_policy

CONF = "/etc/tarasecfw.conf"
MANAGER_CONF = "/etc/tarasec-server-manager.conf"
TOKEN_PATH = "/etc/tarasec/agent-node.token"
URL = "https://tarasec.org/ops/agent/api.php"
AUDIT_PATH = "/var/log/tarasec/server-manager-actions.jsonl"
STATUS_PATH = "/var/lib/tarasec/agent-status.json"
CONTAINMENT_STATE = "/run/tarasec/ssh-containment.json"
CONTAINMENT_COMMENT = "tarasec-ai-temporary-ssh-containment"


def setting(name, path=CONF):
    try:
        with open(path, encoding="utf-8") as source:
            for line in source:
                match = re.match(r"^\s*" + re.escape(name) + r"\s*=\s*(.*?)\s*(?:#.*)?$", line)
                if match:
                    return match.group(1).strip().strip("'\"")
    except OSError:
        pass
    return ""


def manager_setting(name, default=""):
    return setting(name, MANAGER_CONF) or default


def enabled(name, default="no"):
    return manager_setting(name, default).lower() in ("1", "yes", "true", "on")


def bounded_int(name, default, minimum, maximum):
    try:
        value = int(manager_setting(name, str(default)))
    except ValueError:
        value = default
    return min(max(value, minimum), maximum)


def audit(event):
    record = {"at": int(time.time()), **event}
    os.makedirs(os.path.dirname(AUDIT_PATH), mode=0o750, exist_ok=True)
    with open(AUDIT_PATH, "a", encoding="utf-8") as target:
        target.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")


def api(action, body, token):
    from enroll_google_manager import enrollment_url
    endpoint = manager_setting("AGENT_APPROVAL_URL", URL)
    enrollment_url(endpoint)  # The same HTTPS-only endpoint validation as enrollment.
    if action == "poll":
        body = dict(body, ssh_source_policy=ssh_source_policy_version())
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        endpoint + "?action=" + action, data=data,
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
        method="POST")
    from enroll_google_manager import NoRedirect
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=12) as response:
        answer = json.load(response)
    if not isinstance(answer, dict) or answer.get("ok") is not True:
        raise RuntimeError("Approval API rejected " + action)
    return answer


def run(*argv):
    return subprocess.run(argv, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=15, check=False)


def google_ssh_state():
    """No source addresses, port, token or approval ID in public status."""
    if not enabled("SSH_GOOGLE_REOPEN_ENABLED"):
        return {"enabled": False, "state": "disabled"}
    import ssh_google_window as window
    state = window.read_state()
    remaining = max(0, int(state.get("until", 0)) - int(time.time()))
    # A saved lease is not proof that firewall hooks still exist. Reconciliation
    # precedes heartbeat; inspect both families before claiming enforcement.
    port, _ = window.configuration()
    verified = all(window.command(tool, "-w", "5", "-C", "INPUT", "-p", "tcp",
        "--dport", str(port), "-m", "conntrack", "--ctstate", "NEW", "-j", window.CHAIN,
        check=False) for tool in ("iptables", "ip6tables"))
    verified = verified and not window.migration_blocked(port)
    return {"enabled": True, "state": ("open" if remaining else "closed") if verified else "unverified",
            "remaining_seconds": remaining if verified else 0, "expires_at": int(state.get("until", 0)) if verified else 0,
            "can_disconnect": enabled("AI_MAY_TERMINATE_EXISTING_SSH_SESSIONS"),
            "console_verified": bool(terminal_state()["verified"])}


def execute_approved_job(job):
    # Read current root-local policy for EVERY operation, including fast polls.
    operator_hash = job.get("approved_operator_sha256")
    local_manager_policy.require_manager(operator_hash)
    if job.get("operation") == "install_ssh_device_key":
        import ssh_device_enrollment
        fingerprint = ssh_device_enrollment.execute(job)
        audit({"action":"install_ssh_device_key", "fingerprint":fingerprint, "success":True})
        return True
    if job.get("operation") == "open_ssh_temporarily":
        if not enabled("SSH_GOOGLE_REOPEN_ENABLED"):
            raise RuntimeError("Google-controlled SSH is not enabled by the owner")
        until = job.get("open_until")
        if isinstance(until, bool) or not isinstance(until, int):
            raise ValueError("Invalid SSH window deadline")
        args = ["/usr/bin/python3", "/usr/local/lib/tarasec/ssh_google_window.py",
                "open", job["id"], str(until), operator_hash]
        if isinstance(job.get("approved_at"), int) and not isinstance(job["approved_at"], bool):
            args.append(str(job["approved_at"]))
        if "window_ip" in job:
            if len(args) != 6 or not isinstance(job["window_ip"], str):
                raise ValueError("Invalid approved SSH source or timestamp")
            args.append(job["window_ip"])
        result = run(*args)
        success = result.returncode == 0
        audit({"action": "open_ssh_temporarily", "success": success})
        return success
    if job.get("operation") == "close_ssh_and_disconnect":
        if not enabled("SSH_GOOGLE_REOPEN_ENABLED") or not enabled("AI_MAY_TERMINATE_EXISTING_SSH_SESSIONS"):
            raise RuntimeError("Local SSH closure/session-termination permission is disabled")
        if not terminal_state()["verified"]:
            raise RuntimeError("Independent recovery console is not declared available")
        result = run("/usr/bin/python3", "/usr/local/lib/tarasec/ssh_google_window.py",
                     "lock", job["id"], operator_hash)
        if result.returncode != 0:
            audit({"action": "close_ssh_and_disconnect", "success": False, "stage": "close_gate"})
            return False
        action = terminate_existing_ssh_sessions(ssh_security_evidence.collect(), terminal_state(),
                                                {"ongoing": False}, operator_requested=True)
        success = bool(action and action.get("result") == "applied")
        if success:
            # SIGTERM delivery alone is not proof the SSH sockets went away.
            try:
                port = int(ssh_security_evidence.collect()["tarasecfw_selected_fields"].get("SSH_PORT", "22"))
                for attempt in range(5):
                    if not established_ssh_session_pids(port):
                        break
                    time.sleep(0.2)
                else:
                    success = False
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired):
                success = False
        audit({"action": "close_ssh_and_disconnect", "success": success})
        return success
    if job.get("operation") == "disable_obsolete_gateway_unit":
        return disable_obsolete_gateway_unit()
    raise RuntimeError("Unknown operation; refusing to execute")



def report_approved_result(job, success, token):
    """Acknowledge execution and attach bounded SSH evidence without a minute wait."""
    body = {"id": job["id"], "nonce": job["nonce"], "success": success}
    operation = job.get("operation")
    if operation == "close_ssh_and_disconnect" or (success and operation == "open_ssh_temporarily"):
        try:
            access = google_ssh_state()
            if success or access.get("state") == "closed":
                body["ssh_access"] = access
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            # Status collection must not lose the execution receipt or rerun the job.
            print("SSH status unavailable after execution", file=sys.stderr)
    return api("result", body, token)

def terminal_state():
    # The owner declares independent recovery access (for example a VM console).
    # Availability is persistent; an unattended VM does not need an operator
    # repeatedly touching a file. Default/missing/no still denies containment.
    declared = enabled("TERMINAL_AVAILABLE")
    # Keep "verified" for older report/API consumers; its basis is explicitly
    # owner declaration, not a live console probe or operator-presence claim.
    return {"declared": declared, "verified": declared, "basis": "owner_declared"}


def ssh_attack_evidence():
    """Return bounded aggregate evidence; never transmit usernames or source addresses."""
    window = bounded_int("SSH_ATTACK_WINDOW_SECONDS", 120, 60, 900)
    result = run("journalctl", "-u", "ssh.service", "-u", "sshd.service",
                 "--since", "%d seconds ago" % window, "-n", "10000",
                 "--no-pager", "-o", "cat")
    patterns = re.compile(r"failed password|invalid user|authentication failure|maximum authentication attempts",
                          re.IGNORECASE)
    failures = sum(1 for line in result.stdout.splitlines() if patterns.search(line))
    threshold = bounded_int("SSH_ATTACK_FAILURE_THRESHOLD", 20, 5, 10000)
    return {"window_seconds": window, "authentication_failures": failures,
            "threshold": threshold, "ongoing": result.returncode == 0 and failures >= threshold}


def forwarding_health(evidence):
    is_gateway = evidence["tarasecfw_selected_fields"].get("IS_GATEWAY") == "1"
    return {"is_gateway": is_gateway,
            "ip_forward": evidence.get("ip_forward") == "1" if is_gateway else None,
            "gateway_service_active": "ActiveState=active" in
                evidence["services"]["tarasec-gateway.service"].get("stdout", "") if is_gateway else None}


def assessment(evidence, concerns, terminal, attack, actions):
    forwarding = forwarding_health(evidence)
    priority = "contain_intrusion" if attack["ongoing"] else (
        "preserve_forwarding" if forwarding["is_gateway"] else "monitor")
    return {
        "schema_version": 1,
        "prompt_version": "server-manager-v1",
        "knowledge_revision": "server-manager-core-v1",
        "priority": priority,
        "summary": ("Ongoing SSH authentication attack detected" if attack["ongoing"] else
                    ("Configuration or service findings need review" if concerns else "No issue found by bounded checks")),
        "confidence": "high" if attack["ongoing"] or not concerns else "medium",
        "ssh_attack": attack,
        "terminal": terminal,
        "forwarding": forwarding,
        "findings": concerns,
        "actions_taken": actions,
    }


def status_snapshot(evidence, concerns, terminal, attack, actions, pending, remote):
    """Bounded local status for the node's normal minute report, with no secrets."""
    fields = evidence["tarasecfw_selected_fields"]
    auth = evidence["sshd_effective_selected_fields"].get("stdout", "").lower()
    ssh_concerns = [item for item in concerns if "ssh" in item.lower() or
                    "password" in item.lower() or "authentication" in item.lower() or
                    "firewall" in item.lower() or "vpn input" in item.lower() or
                    "honeypot" in item.lower() or "ipv6 input" in item.lower()]
    ssh = {
        "status": "needs_review" if ssh_concerns else "no_findings_in_bounded_checks",
        "listener_checked": evidence["ssh_listeners"].get("exit_code") == 0,
        "syntax_valid": evidence["sshd_syntax"].get("exit_code") == 0,
        "authentication_methods": next((line.split(None, 1)[1] for line in auth.splitlines()
                                         if line.startswith("authenticationmethods ")), "unknown"),
        "password_alone_possible": "authenticationmethods any" in auth and
                                   "passwordauthentication yes" in auth,
        "honeypot_configured": fields.get("SSH_HONEYPOT", "").lower() in ("on", "yes", "1"),
        "ipv4_firewall_checked": evidence["filter_rules"].get("exit_code") == 0,
        "ipv6_firewall_checked": evidence.get("ipv6_filter_rules", {}).get("exit_code") == 0,
        "findings": ssh_concerns[:8],
    }
    messages = list(dict.fromkeys((concerns + pending)))[:12]
    return {
        "checked_at": int(time.time()),
        "engine": "bounded_checks",
        "status": ("checking" if remote == "checking" else
                   "attention" if concerns or attack["ongoing"] or actions or pending or
                   remote == "unavailable" else "ok"),
        "summary": ("Ongoing SSH authentication attack detected" if attack["ongoing"] else
                    "Operator review needed" if messages else "No findings in bounded checks"),
        "pending_operator_messages": messages,
        "ssh_protection": ssh,
        "ssh_attack_ongoing": bool(attack["ongoing"]),
        "recovery_console_verified": bool(terminal["verified"]),
        "forwarding": forwarding_health(evidence),
        "actions": [dict(action=a.get("action", "unknown"), result=a.get("result", "unknown"))
                    for a in actions[:8]],
        "approval_service": remote,
    }


def write_status_snapshot(status):
    directory = os.path.dirname(STATUS_PATH)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".agent-status-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as target:
            os.fchmod(target.fileno(), 0o600)
            json.dump(status, target, separators=(",", ":"), sort_keys=True)
            target.write("\n")
        os.replace(temporary, STATUS_PATH)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def containment_rule(port, delete=False):
    action = "-D" if delete else "-I"
    argv = ["iptables", action, "INPUT"]
    if not delete:
        argv.append("1")
    argv += ["-p", "tcp", "--dport", str(port), "-m", "conntrack", "--ctstate", "NEW",
             "-m", "comment", "--comment", CONTAINMENT_COMMENT,
             "-j", "REJECT", "--reject-with", "tcp-reset"]
    return run(*argv)


def rollback_containment():
    try:
        with open(CONTAINMENT_STATE, encoding="utf-8") as source:
            state = json.load(source)
    except (OSError, ValueError):
        return False
    result = containment_rule(int(state["port"]), delete=True)
    if result.returncode == 0:
        try:
            os.unlink(CONTAINMENT_STATE)
        except OSError:
            pass
        audit({"action": "ssh_containment_rollback", "success": True})
        return True
    return False


def contain_ssh(evidence, terminal, attack):
    if not enabled("AI_MAY_CLOSE_SSH_DURING_ACTIVE_ATTACK") or not terminal["verified"] or not attack["ongoing"]:
        return None
    if os.path.exists(CONTAINMENT_STATE):
        return {"action": "ssh_new_connections_blocked", "result": "already_active"}
    port = int(evidence["tarasecfw_selected_fields"].get("SSH_PORT", "22"))
    duration = bounded_int("SSH_CONTAINMENT_SECONDS", 600, 60, 3600)
    before = forwarding_health(evidence)
    result = containment_rule(port)
    if result.returncode != 0:
        audit({"action": "ssh_new_connections_blocked", "success": False,
               "error": result.stderr[:300]})
        return {"action": "ssh_new_connections_blocked", "result": "failed"}
    os.makedirs(os.path.dirname(CONTAINMENT_STATE), mode=0o755, exist_ok=True)
    with open(CONTAINMENT_STATE, "w", encoding="utf-8") as target:
        json.dump({"port": port, "expires": int(time.time()) + duration}, target)
    timer = run("systemd-run", "--quiet", "--collect", "--unit=tarasec-ssh-containment-rollback",
                "--on-active=%ds" % duration, "/usr/bin/python3",
                "/usr/local/lib/tarasec/agent_approval_worker.py", "--rollback-ssh-containment")
    if timer.returncode != 0:
        containment_rule(port, delete=True)
        try:
            os.unlink(CONTAINMENT_STATE)
        except OSError:
            pass
        audit({"action": "ssh_new_connections_blocked", "success": False,
               "error": "automatic rollback could not be scheduled"})
        return {"action": "ssh_new_connections_blocked", "result": "failed_safe"}
    after = forwarding_health(ssh_security_evidence.collect())
    action = {"action": "ssh_new_connections_blocked", "result": "applied",
              "reason": "ongoing_attack", "existing_sessions_interrupted": False,
              "duration_seconds": duration, "forwarding_before": before,
              "forwarding_after": after}
    audit({**action, "success": True})
    return action


def established_ssh_session_pids(port):
    """Find sshd processes owning established sockets on the admin port."""
    result = run("ss", "-Htnp", "state", "established")
    if result.returncode != 0:
        raise RuntimeError("Could not inspect established SSH sessions")
    pids = set()
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) < 5 or columns[2].rsplit(":", 1)[-1] != str(port):
            continue
        for match in re.finditer(r'\("sshd(?:-session)?",pid=([0-9]+),', line):
            pid = int(match.group(1))
            if pid > 1:
                pids.add(pid)
    return sorted(pids)


def terminate_existing_ssh_sessions(evidence, terminal, attack, operator_requested=False):
    if (not enabled("AI_MAY_TERMINATE_EXISTING_SSH_SESSIONS")
            or not terminal["verified"] or (not operator_requested and not attack["ongoing"])):
        return None
    port = int(evidence["tarasecfw_selected_fields"].get("SSH_PORT", "22"))
    try:
        pids = established_ssh_session_pids(port)
    except RuntimeError as exc:
        audit({"action": "terminate_existing_ssh_sessions", "success": False,
               "error": str(exc)})
        return {"action": "terminate_existing_ssh_sessions", "result": "inspection_failed",
                "sessions_terminated": 0}
    terminated = 0
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
            terminated += 1
        except ProcessLookupError:
            continue
        except OSError as exc:
            audit({"action": "terminate_existing_ssh_sessions", "success": False,
                   "sessions_terminated": terminated, "error": str(exc)})
            return {"action": "terminate_existing_ssh_sessions", "result": "partially_applied",
                    "sessions_terminated": terminated}
    action = {"action": "terminate_existing_ssh_sessions", "result": "applied",
              "reason": "operator_request_with_declared_console" if operator_requested else "ongoing_attack_with_declared_console",
              "sessions_terminated": terminated,
              "forwarding_after": forwarding_health(ssh_security_evidence.collect())}
    audit({**action, "success": True})
    return action


def health(evidence):
    fields = evidence["tarasecfw_selected_fields"]
    port = fields.get("SSH_PORT", "22")
    trap_port = fields.get("SSH_HONEYPOT_PORT", "22")
    listeners = evidence["ssh_listeners"].get("stdout", "")
    auth = evidence["sshd_effective_selected_fields"].get("stdout", "")
    rules = evidence["filter_rules"].get("stdout", "").splitlines()
    concerns = []
    # With socket activation (Ubuntu 24.04 ssh.socket) systemd owns the port and
    # /run/sshd only exists once sshd has started, so after a boot `sshd -t` fails
    # with this one message although the configuration is valid.
    syntax = evidence["sshd_syntax"]
    not_started = (syntax.get("stderr", "").strip() == "Missing privilege separation directory: /run/sshd")
    if syntax.get("exit_code") != 0 and not not_started:
        concerns.append("SSH configuration invalid")
    if not any(":" + port + " " in line and ('"sshd"' in line or '"systemd",pid=1,' in line)
               for line in listeners.splitlines()):
        concerns.append("SSH listener missing")
    if fields.get("SSH_HONEYPOT", "").lower() in ("on", "yes", "1"):
        if not any(":" + trap_port + " " in line and "python" in line for line in listeners.splitlines()):
            concerns.append("Honeypot listener missing")
    if "authenticationmethods any" in auth and "passwordauthentication yes" in auth:
        concerns.append("Password alone may authenticate")
    interface = fields.get("CONTROL_INTERFACE") or fields.get("WAN_INTERFACE", "wt0")
    all_vpn = "-A INPUT -i " + interface + " -j ACCEPT"
    if all_vpn in rules:
        concerns.append("Broad VPN INPUT acceptance")
    if evidence["services"]["tarasec-gateway.service"]["stdout"].find("ActiveState=failed") >= 0:
        concerns.append("Failed local service")
    if evidence["filter_rules"].get("exit_code") != 0 or not rules:
        concerns.append("IPv4 firewall evidence unavailable")
    # An SSH listener on IPv6 needs separately inspected IPv6 firewall policy.
    # Socket activation: after a boot only systemd holds the port until sshd starts.
    ipv6_listener = any("[::]:" + port + " " in line and ('"sshd"' in line or '"systemd",pid=1,' in line)
                        for line in listeners.splitlines())
    if ipv6_listener:
        ipv6 = evidence.get("ipv6_filter_rules", {})
        ipv6_rules = ipv6.get("stdout", "").splitlines()
        if ipv6.get("exit_code") != 0 or not ipv6_rules:
            concerns.append("IPv6 firewall evidence unavailable")
        elif "-P INPUT ACCEPT" in ipv6_rules:
            concerns.append("IPv6 INPUT policy accepts traffic by default")
        if "-A INPUT -i " + interface + " -j ACCEPT" in ipv6_rules:
            concerns.append("Broad VPN IPv6 INPUT acceptance")
    return concerns


def obsolete_unit_candidate(evidence):
    # A non-gateway has no use for tarasec-gateway.service (netfilter-persistent loads
    # its rules), so a failed, enabled unit is obsolete whatever its exit status: a
    # missing program (203) or a script that runs and fails (1). Disabling it runs
    # nothing and leaves live rules unchanged.
    fields = evidence["tarasecfw_selected_fields"]
    gateway = evidence["services"]["tarasec-gateway.service"]
    persistent = evidence["services"]["netfilter-persistent.service"]
    return (
        fields.get("IS_GATEWAY") == "0"
        and "ActiveState=failed" in gateway.get("stdout", "")
        and gateway.get("enabled", {}).get("stdout", "").strip() == "enabled"
        and persistent.get("enabled", {}).get("stdout", "").strip() == "enabled"
        and "ActiveState=active" in persistent.get("stdout", "")
    )


def disable_obsolete_gateway_unit():
    # Revalidate immediately before modifying anything. Running a service
    # from a user-writable checkout as root is never part of this operation.
    evidence = ssh_security_evidence.collect()
    gateway = evidence["services"]["tarasec-gateway.service"]
    if gateway.get("enabled", {}).get("stdout", "").strip() == "disabled":
        return True
    if not obsolete_unit_candidate(evidence):
        raise RuntimeError("Local safety checks no longer match the approved proposal")
    result = run("systemctl", "disable", "tarasec-gateway.service")
    if result.returncode != 0:
        raise RuntimeError("Could not disable obsolete unit: " + result.stderr[:300])
    run("systemctl", "reset-failed", "tarasec-gateway.service")
    return run("systemctl", "is-enabled", "tarasec-gateway.service").returncode != 0


def reported_boot_id():
    """A worker restart retains this ID; an OS reboot changes it."""
    try:
        value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        return value if re.fullmatch(r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}', value) else None
    except OSError:
        return None


def ssh_client_peers():
    """Bounded public NetBird identities; returned only to authorized managers."""
    try:
        value = json.loads(run("netbird", "status", "--json").stdout)
        peers = value.get("peers", {}).get("details", [])
        return [{"ip": str(p.get("netbirdIp", "")).split("/")[0],
                 "public_key": str(p.get("publicKey", "")),
                 "name": str(p.get("fqdn", ""))[:64]}
                for p in peers[:32] if isinstance(p, dict)]
    except (OSError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
        return []


def ssh_source_policy_version():
    try:
        import ssh_enrollment_source
        import ssh_device_enrollment
        version = ssh_enrollment_source.VERSION
        return version if getattr(ssh_device_enrollment, "SOURCE_POLICY_VERSION", 0) == version else 0
    except ImportError:
        return 0


def main():
    if os.geteuid() != 0:
        raise RuntimeError("Run as root")
    if len(sys.argv) == 2 and sys.argv[1] == "--rollback-ssh-containment":
        return 0 if rollback_containment() else 1
    token = open(TOKEN_PATH, encoding="ascii").read().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", token):
        raise RuntimeError("Invalid node token")
    nickname = setting("AGENT_PUBLIC_NICKNAME")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9 _-]{2,31}", nickname):
        raise RuntimeError("Set AGENT_PUBLIC_NICKNAME in /etc/tarasecfw.conf")
    if enabled("SSH_GOOGLE_REOPEN_ENABLED"):
        result = run("/usr/bin/python3", "/usr/local/lib/tarasec/ssh_google_window.py", "reconcile")
        if result.returncode != 0:
            raise RuntimeError("Google SSH reconciliation failed: " + result.stderr[:300])
    evidence = ssh_security_evidence.collect()
    concerns = health(evidence)
    terminal = terminal_state()
    attack = ssh_attack_evidence()
    actions = []
    contained = contain_ssh(evidence, terminal, attack)
    if contained:
        actions.append(contained)
    terminated = terminate_existing_ssh_sessions(evidence, terminal, attack)
    if terminated:
        actions.append(terminated)
    current_assessment = assessment(evidence, concerns, terminal, attack, actions)
    needs_attention = bool(concerns or attack["ongoing"] or actions)
    pending = []
    remote = "checking"
    heartbeat = {"status": "checking"}
    try:
        with open(STATUS_PATH, encoding="utf-8") as source:
            previous = json.loads(source.read(16384))
        accepted_at = previous.get("approval_heartbeat", {}).get("accepted_at")
        if type(accepted_at) is int and accepted_at > 0:
            heartbeat["accepted_at"] = accepted_at
    except (OSError, ValueError, AttributeError):
        pass
    write_status_snapshot(dict(
        status_snapshot(evidence, concerns, terminal, attack, actions, pending, remote),
        approval_heartbeat=heartbeat,
    ))
    try:
        api("heartbeat", {"nickname": nickname,
                          "level": "attention" if needs_attention else "ok",
                          "findings": concerns,
                          "assessment": current_assessment,
                          "boot_id": reported_boot_id(),
                          "ssh_access": google_ssh_state(),
                          "ssh_client_peers": ssh_client_peers(),
                          "ssh_source_policy": ssh_source_policy_version()}, token)
        heartbeat = {"status": "accepted", "accepted_at": int(time.time())}
        remote = "connected"
        print("Agent status: " + ("needs review (" + str(len(concerns)) + " checks)" if concerns else "operating"))
        if obsolete_unit_candidate(evidence):
            proposal = api("propose", {"operation": "disable_obsolete_gateway_unit"}, token)
            if proposal["state"] == "pending":
                pending.append("Approval pending: disable obsolete gateway service")
            print("Proposal " + proposal["id"] + ": " + proposal["state"])
        job = api("poll", {}, token).get("job")
        if not job:
            return
        success = False
        try:
            success = execute_approved_job(job)
        except Exception as exc:
            print("Approved operation failed: " + str(exc), file=sys.stderr)
        report_approved_result(job, success, token)
        if not success:
            pending.append("Approved operation failed; operator review needed")
        print("Approved operation " + ("completed" if success else "failed"))
    except (OSError, ValueError, RuntimeError, urllib.error.URLError):
        if heartbeat["status"] == "checking":
            heartbeat["status"] = "failed"
        remote = "unavailable"
        pending.append("Approval service unavailable; check agent journal")
        raise
    finally:
        if remote == "checking":
            # Ended (stopped by systemd or an unexpected error) before the approval
            # service answered: never leave the interim "checking" snapshot behind.
            remote = "unavailable"
            if heartbeat["status"] == "checking":
                heartbeat["status"] = "failed"
            pending.append("Agent run ended before the approval service answered; check agent journal")
        write_status_snapshot(dict(
            status_snapshot(evidence, concerns, terminal, attack, actions, pending, remote),
            approval_heartbeat=heartbeat,
        ))


def stop_on_sigterm(signum, frame):
    # systemd stops a run past TimeoutStartSec with SIGTERM. Exit through
    # SystemExit so the final status snapshot in main() is still written.
    sys.exit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop_on_sigterm)
    try:
        result = main()
        if isinstance(result, int):
            sys.exit(result)
    except (OSError, ValueError, RuntimeError, urllib.error.URLError) as exc:
        print("Agent unavailable: " + str(exc), file=sys.stderr)
        sys.exit(1)




