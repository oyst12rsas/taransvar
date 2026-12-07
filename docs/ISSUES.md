# Issue catalog

Generated from `misc/operations_issue_catalog.json` by
`python3 misc/operations_issue_catalog.py --markdown`. Do not edit by hand.

Each issue key the operations agent can raise has an entry here. The action says
what happens to it:

| Action | Meaning |
| --- | --- |
| `ignore` | Shown, but not worked on. Needs a reason. |
| `handle_locally` | A named local handler fixes it without AI; after repeated failures it goes to the AI. |
| `send_inhouse_ai` | Sent to the AI this unit is configured to use. |

Keys not listed here get `send_inhouse_ai`. An entry `category:*`
covers every key in that category without an entry of its own.

## Local catalog

Each unit can override and extend these defaults in `/etc/tarasec/operations-issue-catalog.json`
(owned by root, not writable by group or others). Upgrades never change it.
An invalid local file is ignored as a whole and raises
`issue_catalog:local_overlay_invalid`. Check it with
`sudo python3 /usr/local/lib/tarasec-operations/operations_issue_catalog.py --check`.

```json
{
  "schema": 1,
  "roles": [
    "gateway"
  ],
  "handlers": {
    "narrow-ipv6-input": {
      "argv": [
        "/usr/local/sbin/narrow-ipv6-input"
      ],
      "timeout": 300,
      "description": "Owner-tested script; gets the issue key as last argument"
    }
  },
  "entries": {
    "security_check:broad_vpn_ipv6_input_acceptance": {
      "action": "handle_locally",
      "handler": "narrow-ipv6-input",
      "escalate_after": 2
    },
    "deployment:tarasec-operations-agent.timer_not_active": {
      "action": "ignore",
      "reason": "Pilot: timer disabled on purpose",
      "until": "2027-03-01"
    }
  }
}
```

A local entry for an existing key only needs the fields it changes. A new key
needs `title`, `action` and `handling`. `roles` sets the unit's roles; without
it the roles assigned to the daily upgrade are used. Entries can set different
actions per role. `until` (YYYY-MM-DD) makes a local entry lapse back to the default.

A handler is a fixed command run as root. It must be owned by root and not
writable by group or others. It gets the issue key as its last argument. Exit 0
only means the fix was attempted: the issue closes when the original check no
longer finds it. After `escalate_after` attempts (default 3)
the issue goes to the AI. Handlers do not run in inspection mode.

`evidence` lists read-only diagnostics (at most 4) that the worker runs
itself when it selects the issue, before it asks the model for the next step.
An entry can set `"evidence": []` to turn this off, and `"auto_evidence": false` in
the operations agent configuration turns it off for every issue. After
`escalate_after` assessments in which the model had the evidence but did not
advance the issue, it goes to the paid model if one is configured, and then to
an operator with the evidence and the remaining blocker.

## Entries

### `service:*`

**A TaraSec service has failed**

- Action: `send_inhouse_ai`
- Raised by: operations_agent.py: systemctl list-units
- How to fix: Read the unit's journal (journalctl -u <unit> -n 100), fix the cause and restart the unit. Do not restart in a loop: a unit that fails again right away needs its cause fixed first.
- Solved when: systemctl reports the unit as no longer failed.

### `resource:pressure`

**Disk or memory over the configured threshold**

- Action: `send_inhouse_ai`
- Raised by: operations_agent.py: resource_protection thresholds
- How to fix: The agent first rotates explicitly disposable logs and runs any configured automatic_actions. If pressure remains, find what grew (du -xh / | sort -h | tail, or ps for memory) and free space only from paths the owner has marked as disposable. Never delete database files.
- Solved when: A new measurement is below the configured thresholds.

### `reboot:required`

**The operating system needs a reboot**

- Action: `send_inhouse_ai`
- Raised by: operations_agent.py: /var/run/reboot-required
- How to fix: The agent's governed reboot routine dispatches only when the readiness inspector reports no blockers and quiet-time/session checks pass. Treat reboot.blockers as authoritative; a missing service alone is not a reason to reboot. If target_tarakernel_missing_or_mismatched, target_dkms_installation_unverified, or target_module_dependencies_failed is reported, propose the owner-approved manual upgrade command so the DKMS adapter can prepare and verify the running and target kernels. Do not claim the reboot will fix module or service findings.
- Solved when: After the reboot, the post-boot checks pass and no reboot is required.

### `upgrade:*`

**Upgrade notice from the primary DB**

- Action: `send_inhouse_ai`
- Raised by: operations_upgrade.py: upgrade notice receipt
- How to fix: Run sudo tarasec upgrade from the reviewed checkout. Production units need confirmation for each upgrade; demo units upgrade automatically in a quiet window.
- Solved when: A fresh notice receipt no longer lists the notice.

### `upgrade_task:*`

**The daily upgrade withheld a task**

- Action: `send_inhouse_ai`
- Raised by: operations_upgrade.py: managed upgrade state (withheld_tasks)
- How to fix: The release marks this task as not automatic (see release.json managed_tasks and docs/STANDARD_UPGRADE.md). Install or test it by hand as that document describes for the task, or wait for a release that makes it ready.
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:tarakernel`

**Kernel module needs local testing**

- Action: `send_inhouse_ai`
- Raised by: managed_upgrade.py: release.json managed_tasks.tarakernel
- How to fix: Nightly upgrades continue to withhold tarakernel for local testing. An explicit owner-run `sudo tarasec upgrade` selects its reviewed DKMS adapter, which prepares and verifies the currently running and newest installed kernels without replacing the loaded module or rebooting. If DKMS, build tools, or matching headers are missing, resolve that prerequisite and rerun the manual upgrade. The nightly task remains withheld until a separately reviewed release changes its state.
- Solved when: The manual upgrade receipt reports tarakernel completed, and the reboot readiness inspector no longer reports target-kernel module/DKMS blockers.

### `upgrade_task:operations`

**Operations agent update is still being tested**

- Action: `ignore` (being_tested tasks run only on the designated test units and reach the rest of the fleet once promoted.)
- Raised by: managed_upgrade.py: release.json managed_tasks.operations
- How to fix: Nothing to do on this unit. The task reaches it when the release marks it ready.
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:ssh-key`

**Administrator SSH key needs manual installation**

- Action: `send_inhouse_ai`
- Raised by: managed_upgrade.py: release.json managed_tasks.ssh-key
- How to fix: Install the administrator's public key by hand as docs/SSH_DEVICE_ENROLLMENT.md describes. The upgrade never installs keys itself.
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:ssh-auth`

**SSH login controls need local testing**

- Action: `send_inhouse_ai`
- Raised by: managed_upgrade.py: release.json managed_tasks.ssh-auth
- How to fix: Apply the SSH authentication change by hand with a second session open, check that key login works before passwords are turned off, and keep a recovery path (docs/SSH_OPERATOR_CONTROLS.md).
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:ssh-window`

**Timed SSH window needs local testing**

- Action: `send_inhouse_ai`
- Raised by: managed_upgrade.py: release.json managed_tasks.ssh-window
- How to fix: Set up the timed SSH window by hand and check that the authorized reopening flow works before SSH is closed (docs/SSH_PORT_MIGRATION.md, docs/manager-ssh.md).
- Solved when: The next daily upgrade run no longer withholds the task.

### `deployment:*`

**Deployment inventory finding**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: deployment_status
- How to fix: A TaraSec component is missing or not configured. Reinstall it from the reviewed checkout (see docs/AI_OPERATIONS_MANUAL.md, Deployment coverage).
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:minute_reporter_not_found_in_cron`

**Minute status reporter is not scheduled**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: deployment_status
- How to fix: Reinstall the minute status reporter from the reviewed checkout so it is scheduled in root's crontab or /etc/cron.d.
- Solved when: The next deployment inventory finds the reporter.

### `deployment:minute_reporter_inventory_unknown`

**Could not inspect the cron tables**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: deployment_status
- How to fix: Check that root's crontab and /etc/cron.d can be read. This finding never closes other findings.
- Solved when: The next deployment inventory inspects cron completely.

### `deployment:managed_upgrade_run_missing_or_stale`

**Managed daily upgrade has no recent run record**

- Action: `send_inhouse_ai`
- Raised by: automatic_upgrade_status.py and operations_deployment.py: deployment_status
- How to fix: Inspect automatic_upgrade evidence, especially timer_next_elapse, timer_last_trigger, scheduler_status, scheduler_reason, service_start and service_exit. Check systemctl list-timers --all tarasec-managed-upgrade.timer and journalctl -u tarasec-managed-upgrade.service --since '48 hours ago'. If a run is due and the timer/service is healthy, request a one-time operator-approved `systemctl start tarasec-managed-upgrade.service`; the managed controller still enforces rollout approval, demo mode, quiet-time and activity checks. Do not claim the timer is fixed until a fresh completed run is reported.
- Solved when: A fresh automatic upgrade snapshot reports a completed run within 36 hours, or gives a current waiting reason and retry time.

### `deployment:automatic_upgrade_monitor_unavailable`

**Automatic upgrade health monitor is not installed**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: systemd unit inventory
- How to fix: From the reviewed TaraSec checkout, run `sudo bash misc/install_upgrade_monitor.sh`. This installs only the read-only monitor timer and report adapter; it does not enroll or start daily upgrades. Keep the installer's backup and verify the next snapshot before closing the issue.
- Solved when: The monitor timer is loaded and a fresh automatic-status snapshot is being written.

### `deployment:automatic_upgrade_monitor_not_active`

**Automatic upgrade health monitor is not active**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: systemd unit inventory
- How to fix: Inspect systemctl status tarasec-upgrade-monitor.timer and its service journal. If the timer unit is present but stopped, restore it through the reviewed `sudo bash misc/install_upgrade_monitor.sh` installer so the reporter adapter and collector timer stay version-matched.
- Solved when: The monitor timer is enabled and active and the snapshot timestamp refreshes.

### `deployment:automatic_upgrade_monitor_report_stale`

**Automatic upgrade health report is missing or stale**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: automatic-status snapshot freshness
- How to fix: Inspect the tarasec-upgrade-monitor.timer and tarasec-upgrade-monitor.service status and journal. If the collector or reporter adapter is missing or mismatched, reinstall the pair from the reviewed checkout with `sudo bash misc/install_upgrade_monitor.sh`; preserve its backup and verify a fresh snapshot.
- Solved when: automatic-status.json has a current checked_at value and reports the timer, service and scheduler evidence.

### `deployment:managed_upgrade_timer_unavailable`

**Managed daily upgrade timer is unavailable**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: systemd unit inventory
- How to fix: Check whether daily maintenance enrollment exists and inspect systemctl status tarasec-managed-upgrade.timer. If enrollment is present but the unit is missing, restore it with the reviewed `sudo tarasec upgrade --enable-daily` flow; do not fabricate or edit the systemd unit by hand.
- Solved when: The enabled managed upgrade timer is active and a fresh monitor snapshot confirms it.

### `deployment:managed_upgrade_timer_not_active`

**Managed daily upgrade timer is not enabled and active**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: systemd unit inventory
- How to fix: Inspect systemctl status tarasec-managed-upgrade.timer and the unit journal. If daily maintenance remains enrolled and there is no owner policy to keep it disabled, restore the timer with the reviewed `sudo tarasec upgrade --enable-daily` flow. Verify its next trigger and do not report success from enablement alone.
- Solved when: The timer is enabled and active, and its next trigger is visible in systemd.

### `deployment:managed_upgrade_service_failed`

**Managed daily upgrade service failed**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: systemd unit inventory
- How to fix: Read the bounded service status and journalctl -u tarasec-managed-upgrade.service --since '48 hours ago'. Correct the reported prerequisite or runtime error before retrying. The service checks rollout policy and activity before any deployment, so prefer the governed one-time service start over running installer components manually.
- Solved when: A subsequent managed upgrade service run completes and the monitor reports its result.

### `deployment:security_enrollment_missing_or_unverified`

**Node security enrollment missing**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: deployment_status
- How to fix: Enroll the node with the security/approval service so /etc/tarasec/agent-node.token exists (docs/OPERATIONS_ACTIVITY_DEPLOYMENT.md).
- Solved when: The next deployment inventory finds a non-empty token file.

### `security:command-tamper`

**Command approval records were changed outside the approval path**

- Action: `send_inhouse_ai`
- Raised by: operations_command_flow.py: report_tamper
- How to fix: Treat as a possible intrusion. Do not act on the changed records. Compare the local approval records with the audit log and escalate to whoever handles security incidents.
- Solved when: A fresh check of the approval records finds no tampering.

### `manual:*`

**Issue reported by an administrator**

- Action: `send_inhouse_ai`
- Raised by: Gatekeeper: Report an issue
- How to fix: Read the administrator's description and investigate. Only an administrator can mark it solved, in Gatekeeper → Report an issue.
- Solved when: An administrator records the check result in Gatekeeper.

### `issue_catalog:local_overlay_invalid`

**Local issue catalog is invalid**

- Action: `send_inhouse_ai`
- Raised by: operations_issue_catalog.py
- How to fix: The local catalog file is ignored until it is fixed, so only the shipped defaults apply. Check it with: sudo python3 /usr/local/lib/tarasec-operations/operations_issue_catalog.py --check. The file must be owned by root and not writable by group or others.
- Solved when: The next agent run loads the local catalog without errors.

### `security_check:*`

**Server manager finding**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Read the finding in Gatekeeper (Server manager) and the evidence in /var/lib/tarasec/agent-status.json.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:ssh_configuration_invalid`

**SSH configuration is invalid**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Run sshd -t to see the error and fix the configuration. Do not restart sshd before sshd -t passes, or the next restart can lock everyone out.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:ssh_listener_missing`

**SSH is not listening on the configured port**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Compare SSH_PORT in /etc/tarasecfw.conf with ss -ltnp and the sshd configuration. Fix it from a console or another working session.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:honeypot_listener_missing`

**SSH honeypot is configured but not listening**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Check the honeypot service and SSH_HONEYPOT_PORT in /etc/tarasecfw.conf, then restart the honeypot.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:password_alone_may_authenticate`

**A password alone can log in over SSH**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Require a key or a second factor. Check that key login works in a separate session before turning passwords off (docs/SSH_OPERATOR_CONTROLS.md).
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:broad_vpn_input_acceptance`

**All IPv4 traffic from the VPN interface is accepted**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- Evidence collected first: `firewall_input` (escalates after 2 assessments without progress)
- How to fix: The rule -A INPUT -i <WAN_INTERFACE> -j ACCEPT lets every VPN peer reach every local port. Do not delete it outright: unit reporting and other traffic may depend on it. List what uses it (iptables -L INPUT -v -n, ss -lntup), add explicit ACCEPT rules for those ports first, then delete the broad rule and persist with netfilter-persistent save. Schedule a rollback before each change.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:broad_vpn_ipv6_input_acceptance`

**All IPv6 traffic from the VPN interface is accepted**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- Evidence collected first: `firewall_input` (escalates after 2 assessments without progress)
- How to fix: On a gateway, firewall_ipv6.sh replaces the broad rule with explicit IPv6 rules: back up with ip6tables-save, schedule a rollback, run sudo bash misc/firewall.sh --ipv6-only, check connectivity, then save to /etc/iptables/rules.v6 and cancel the rollback (docs/GATEWAY_IPV6_INPUT.md). On other units, narrow the rule by hand the same way as for IPv4.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:ipv6_input_policy_accepts_traffic_by_default`

**IPv6 INPUT policy is ACCEPT**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Add explicit IPv6 rules for the services that must stay reachable, then set ip6tables -P INPUT DROP. On a gateway, firewall_ipv6.sh does both (docs/GATEWAY_IPV6_INPUT.md).
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:ipv4_firewall_evidence_unavailable`

**IPv4 firewall rules could not be read**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Check that iptables -S works for root and that the server manager runs as root.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:ipv6_firewall_evidence_unavailable`

**IPv6 firewall rules could not be read**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Check that ip6tables -S works for root and that the server manager runs as root.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:failed_local_service`

**The gateway firewall service has failed**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- How to fix: Read journalctl -u tarasec-gateway.service. On a unit that is not a gateway the unit may be obsolete; the server manager can propose disabling it.
- Solved when: The next server manager assessment no longer reports the finding.

