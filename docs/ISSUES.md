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
| `send_to_owner` | Nothing on the unit may fix it: goes straight to the owner with the fix below, without asking the AI. |

An entry can also name a fix already on its way: `handled_by: nightly_upgrade` or
`fixed_in_release: N`. On a unit with managed upgrades the issue then waits for it,
asking nobody, and is checked again afterwards. Still there: it goes on as usual
(and never waits for the same thing twice). A case already with the owner closes
itself when complete fresh checks find it clear for an hour, whether an update or
another repair fixed it;
if it comes back within 7 days it goes straight back to the owner. A new exact
catalog entry that adds reviewed evidence or a repair path gives an existing owner
case one fresh automatic assessment.

Entries may set `severity` to `critical`, `warning` or `info` (default `critical`).
A warning handed to the owner stays yellow; only critical owner handoffs create
the immediate-intervention indicator.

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
longer finds it. Exit 75 means nothing was tried because something else is busy: it
does not count as an attempt. After `escalate_after` attempts (default 3)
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

- Action: `handle_locally`
- Raised by: operations_agent.py: systemctl list-units
- How to fix: The agent has already started it twice and it did not stay up. Read the unit's journal (journalctl -u <unit> -n 100), fix the cause and restart the unit. Do not restart in a loop: a unit that fails again right away needs its cause fixed first.
- Solved when: systemctl reports the unit as no longer failed.

### `account_service:unavailable`

**The central account service is unavailable**

- Action: `ignore` (The outage is on the central side. The unit retries every minute and the issue closes by itself when the service answers.)
- Severity: `warning`
- Raised by: gateway_app_poll.php: HTTP 502/503 central_service_unavailable from the account website
- How to fix: Nothing to do on this unit. Whoever runs the account website checks that it reaches the central account API: its VPN connection first, then the API itself.
- Solved when: The next poll reaches the account service.

### `service:tarasec-gateway-app.service`

**Hosted gateway app poller failed**

- Action: `send_inhouse_ai`
- Raised by: operations_agent.py: failed systemd units
- Evidence collected first: `gateway_app_service` (escalates after 3 assessments without progress)
- How to fix: Inspect the service and timer evidence first. Identify whether the failure is a missing executable/configuration, local database or schema prerequisite, or account-service connectivity problem. Repair only the confirmed cause, then run the poller once and verify its timer succeeds. If a prerequisite or provider-side failure needs an administrator, hand it over with the evidence and the exact proposed repair; do not report a blind restart as a fix.
- Solved when: A fresh service check no longer reports tarasec-gateway-app.service as failed.

### `resource:pressure`

**Disk or load over the configured threshold**

- Action: `send_inhouse_ai`
- Raised by: operations_agent.py: resource_protection thresholds
- How to fix: The agent first rotates explicitly disposable logs and runs any configured automatic_actions. If pressure remains, find what grew (du -xh / | sort -h | tail) and free space only from paths the owner has marked as disposable. Never delete database files.
- Solved when: A new measurement is below the configured thresholds.

### `resource:memory`

**Too little memory available**

- Action: `send_inhouse_ai`
- Raised by: operations_agent.py: resource_protection.memory_available_percent
- Evidence collected first: `memory_usage` (escalates after 3 assessments without progress)
- How to fix: memory_usage lists the programs that hold the memory. If a TaraSec worker holds far more than its usual size, propose restarting that service. If the database is largest, compare its buffer settings with the total memory. No swap on a machine under 2 GiB means a short peak kills a program: say so. Otherwise report the program, its memory and the choice the owner has: more memory, or running less. Never stop the database, SSH or the gateway. Disk and log checks do not explain memory use.
- Solved when: Available memory is back above the configured threshold plus its margin.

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

- Action: `send_to_owner`
- Severity: `info`
- Raised by: operations_upgrade.py: managed upgrade state (withheld_tasks)
- How to fix: The release marks this task as not automatic (see release.json managed_tasks and docs/STANDARD_UPGRADE.md). Install or test it by hand as that document describes for the task, or wait for a release that makes it ready.
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:tarakernel`

**Kernel module could not be prepared by the daily upgrade**

- Action: `send_to_owner`
- Severity: `info`
- Raised by: managed_upgrade.py: release.json managed_tasks.tarakernel
- How to fix: The daily upgrade builds and verifies tarakernel for the running and newest installed kernels, and installs dkms, build-essential and matching headers when they are missing. It does not replace the loaded module or reboot: a new build is used from the next reboot. The task is withheld when a prerequisite could not be installed. Read the daily upgrade's pending reason, make the packages installable (apt sources, disk space, headers for a custom kernel), then wait for the next daily run or run `sudo tarasec upgrade`. See docs/TARAKERNEL_DKMS.md.
- Solved when: The next daily upgrade run no longer withholds tarakernel, and the reboot readiness inspector no longer reports target-kernel module/DKMS blockers.

### `upgrade_task:operations`

**Operations agent update is still being tested**

- Action: `ignore` (being_tested tasks run only on the designated test units and reach the rest of the fleet once promoted.)
- Raised by: managed_upgrade.py: release.json managed_tasks.operations
- How to fix: Nothing to do on this unit. The task reaches it when the release marks it ready.
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:ssh-key`

**Administrator SSH key needs manual installation**

- Action: `send_to_owner`
- Severity: `info`
- Raised by: managed_upgrade.py: release.json managed_tasks.ssh-key
- How to fix: Install the administrator's public key by hand as docs/SSH_DEVICE_ENROLLMENT.md describes. The upgrade never installs keys itself.
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:ssh-auth`

**SSH login controls need local testing**

- Action: `send_to_owner`
- Severity: `info`
- Raised by: managed_upgrade.py: release.json managed_tasks.ssh-auth
- How to fix: Require both the administrator key and the account password: install the key first, then run `sudo tarasec upgrade --configure-ssh-auth` with a second session open, and confirm a new login that asks for both (docs/STANDARD_UPGRADE.md, docs/SSH_OPERATOR_CONTROLS.md).
- Solved when: The next daily upgrade run no longer withholds the task.

### `upgrade_task:ssh-window`

**Timed SSH window needs local testing**

- Action: `ignore` (Optional: the timed Google SSH window is only turned on by the owner from the console (docs/google-ssh.md). Without it, SSH stays as configured.)
- Severity: `info`
- Raised by: managed_upgrade.py: release.json managed_tasks.ssh-window
- How to fix: Set up the timed SSH window by hand and check that the authorized reopening flow works before SSH is closed (docs/SSH_PORT_MIGRATION.md, docs/manager-ssh.md).
- Solved when: The next daily upgrade run no longer withholds the task.

### `ssh_policy:closed_honeypot`

**Optional honeypot for closed Google SSH windows**

- Action: `send_to_owner`
- Severity: `warning`
- Raised by: operations_issues.py: local SSH and honeypot policy
- How to fix: Choose Yes for guided setup, No to keep the current behaviour, or use the manual AI prompt in local Gatekeeper Issues. A reply never changes firewall rules. See docs/SSH_PORT_MIGRATION.md.
- Solved when: A local decision to decline is remembered. An explicit SSH_CLOSED_HONEYPOT setting resolves the question. Test routing separately.

### `firmware:*`

**Firmware updates are available**

- Action: `send_to_owner`
- Severity: `warning`
- Raised by: operations_issues.py: fwupdmgr get-upgrades --json (not on virtual machines: their firmware is the host's)
- Evidence collected first: `firmware_updates` (escalates after 3 assessments without progress)
- How to fix: Confirm which devices and release notes are affected with fwupdmgr get-upgrades. Firmware availability is an inventory finding, not authorization to flash firmware. Present the proposed update, power/reboot requirements, and recovery considerations for the owner or the local maintenance policy to decide.
- Solved when: Run fwupdmgr get-upgrades again and confirm the available update is no longer listed after an authorized update.

### `package_update:*`

**Operating system package updates are available**

- Action: `send_to_owner`
- Severity: `warning`
- Fixed by: the managed nightly upgrade (waits for it first)
- Raised by: misc/crontasks.pl: apt-check minute-report handoff
- Evidence collected first: `package_updates` (escalates after 3 assessments without progress)
- How to fix: Managed units install OS updates at the start of the nightly upgrade (03:00 Europe/Oslo), before the TaraSec release, so this first waits for that run. If updates remain afterwards: sudo tarasec upgrade installs them at once; held-back packages need apt-get install of the named packages; phased updates arrive by themselves within days. Check /var/lib/tarasec/upgrade/state.json (os_packages) for the nightly result.
- Solved when: A fresh package check reports no pending updates, or the remaining updates and the policy blocker are recorded for the administrator.

### `firewall_logging:*`

**Firewall or rsyslog logging needs attention**

- Action: `send_inhouse_ai`
- Severity: `warning`
- Raised by: misc/crontasks.pl: firewall LOG and rsyslog forwarding status
- Evidence collected first: `firewall_logging` (escalates after 2 assessments without progress)
- How to fix: Inspect the current firewall LOG rule, rsyslog service, configured destinations, and node role. Missing log forwarding is a warning unless accompanied by evidence of an active attack or broken firewall policy. Correct only the logging configuration while preserving traffic rules; if safe repair cannot be verified, escalate with evidence and the exact proposed change.
- Solved when: A fresh status report confirms required firewall logging and forwarding to the configured central DB server.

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

### `deployment:security_enrollment_missing_or_unverified`

**Node security enrollment missing**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: deployment_status
- How to fix: Enroll the node with the security/approval service so /etc/tarasec/agent-node.token exists (docs/OPERATIONS_ACTIVITY_DEPLOYMENT.md).
- Solved when: The next deployment inventory finds a non-empty token file.

### `deployment:firewall_ssh_guard_conflicts_with_config`

**Hand-written SSH guard stops the firewall from starting**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config` (escalates after 2 assessments without progress)
- How to fix: The hand-written /usr/local/sbin/tarasec-ssh-source-guard.sh checks old SSH_PORT or SSH_ALLOWED_SOURCES values, so the firewall start fails. /etc/tarasecfw.conf holds the owner's current settings and is correct. firewall_config shows each asserted value next to the config value, the files that call the guard, and the firewall service journal. Steps: copy the guard to a dated .bak file (/usr/bin/cp -p); change each stale asserted value to the config value with /usr/bin/sed -i using a | delimiter and the exact old and new text; check the guard with /usr/bin/bash -n; restart the failed firewall service from firewall_config.units and check that it is active. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding and the firewall service is active.

### `deployment:firewall_ssh_rule_ignores_allowed_sources`

**Firewall accepts administrator SSH from any source**

- Action: `handle_locally`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config`, `firewall_input` (escalates after 2 assessments without progress)
- How to fix: The agent already ran the known repair and it did not clear this: it was refused (a recent SSH login is not in the allowed sources, or AUTO_FIREWALL_FIXES is off) or it failed. If it was refused, report that and do not delete the rule. SSH_ALLOWED_SOURCES is set, but the live INPUT chain has '-A INPUT -p tcp -m tcp --dport <SSH_PORT> -j ACCEPT', which lets anyone reach SSH. firewall_config gives SSH_PORT and SSH_ALLOWED_SOURCES; firewall_input gives the numbered rules. Steps: insert an ACCEPT rule for each allowed source above the broad rule (/usr/sbin/iptables -I INPUT <line> -p tcp -s <source> --dport <port> -j ACCEPT); then delete the exact broad rule (/usr/sbin/iptables -D INPUT -p tcp -m tcp --dport <port> -j ACCEPT; recovery re-inserts it at the same line); then /usr/sbin/netfilter-persistent save. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:firewall_ipv6_input_policy_accept`

**IPv6 INPUT policy is ACCEPT on a gateway**

- Action: `handle_locally`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_input` (escalates after 2 assessments without progress)
- How to fix: The agent already ran the known repair and it did not clear this: it was refused (a recent SSH login is not in the allowed sources, or AUTO_FIREWALL_FIXES is off) or it failed. If it was refused, report that and do not delete the rule. Every IPv6 packet not matched by a rule is accepted. firewall_input shows the IPv6 rules and the listeners. Steps: copy /etc/iptables/rules.v6 to a dated .bak file (/usr/bin/cp -p); add explicit IPv6 ACCEPT rules for the listeners that must stay reachable (established/related, loopback, ICMPv6, the services in use); then /usr/sbin/ip6tables -P INPUT DROP (recovery: /usr/sbin/ip6tables -P INPUT ACCEPT); then /usr/sbin/netfilter-persistent save. docs/GATEWAY_IPV6_INPUT.md describes the rules firewall_ipv6.sh would create. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:firewall_saved_rules_older_than_config`

**Saved firewall rules are older than the firewall settings**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config`, `firewall_input` (escalates after 2 assessments without progress)
- How to fix: Boot restores /etc/iptables/rules.v4, which was saved before /etc/tarasecfw.conf last changed. Fix any other open firewall_* finding first, or the old drift is saved. Then check with firewall_input and firewall_config that the live rules match the settings (SSH port, allowed sources, IPv6 policy) and copy the saved files to dated .bak files. Then run /usr/sbin/netfilter-persistent save; recovery copies the .bak files back. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:firewall_saved_rules_missing`

**No saved firewall rules**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config`, `firewall_input` (escalates after 2 assessments without progress)
- How to fix: /etc/iptables/rules.v4 is missing, so a reboot starts without the TaraSec firewall. Check with firewall_input that the live rules are the TaraSec firewall (SSH gate chains present, INPUT not wide open) and fix other firewall_* findings first. Then run /usr/sbin/netfilter-persistent save. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory finds saved rules.

### `deployment:firewall_service_failed`

**The firewall restore service failed**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config` (escalates after 2 assessments without progress)
- How to fix: netfilter-persistent failed, so saved rules may not be restored after a reboot. firewall_config has the unit state and its last journal lines. Fix the cause the journal shows (often the hand-written SSH guard, which has its own finding, or a rule file that does not load), then /usr/bin/systemctl restart netfilter-persistent.service and check it is active. Do not restart again without a fix in between. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:firewall_service_not_enabled`

**The firewall restore service is not enabled**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config` (escalates after 2 assessments without progress)
- How to fix: netfilter-persistent is installed but not enabled, so a reboot starts without saved rules. Make sure the saved rules are current (see the saved-rules findings), then /usr/bin/systemctl enable netfilter-persistent.service (recovery: systemctl disable). Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:firewall_service_not_installed`

**The firewall restore service is not installed**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config` (escalates after 2 assessments without progress)
- How to fix: netfilter-persistent is not installed, so firewall rules are lost at reboot. Install it with /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install -y iptables-persistent, then check with firewall_input that the live rules are still the TaraSec firewall and run /usr/sbin/netfilter-persistent save. Propose one command per assessment as argv with expected_result and a recovery_plan that names the exact restore command; it goes to Gatekeeper for approval. Back up a file before changing it. Never flush chains, never change /etc/tarasecfw.conf to match old rules, and never remove the SSH gate chains or the app SSH window.
- Solved when: The next deployment inventory no longer reports the finding.

### `deployment:firewall_service_state_unknown`

**The firewall restore service state could not be read**

- Action: `send_inhouse_ai`
- Raised by: operations_deployment.py: firewall_findings (gateways)
- Evidence collected first: `firewall_config` (escalates after 2 assessments without progress)
- How to fix: systemctl show failed for netfilter-persistent.service. firewall_config repeats the read and shows the journal. If systemd itself does not answer, escalate with what firewall_config returned.
- Solved when: The next deployment inventory reads the service state.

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

### `loopback_address:*`

**An address on lo hides another host**

- Action: `send_inhouse_ai`
- Raised by: operations_issues.py: shadowed_loopback_findings
- How to fix: An address on the loopback interface lies inside a network this node is attached to, usually a VPN peer's address left behind by a network test that ran outside a disposable namespace. That host can no longer connect to this node (SSH included). Check that no listener is bound to the address (ss -tulnp), then remove it with ip addr del <address>/<prefix> dev lo. If it comes back, find what adds it (systemd units and scripts that run ip addr add ... dev lo) and fix that routine in the repository.
- Solved when: The next agent run finds no lo address inside an attached network.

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

**All IPv4 traffic from the control interface is accepted**

- Action: `send_inhouse_ai`
- Raised by: agent_approval_worker.py: health()
- Evidence collected first: `firewall_input` (escalates after 2 assessments without progress)
- How to fix: The rule -A INPUT -i <CONTROL_INTERFACE> -j ACCEPT lets every control-network peer reach every local port. Do not delete it outright: unit reporting and other traffic may depend on it. List what uses it (iptables -L INPUT -v -n, ss -lntup), add explicit ACCEPT rules for those ports first, then delete the broad rule and persist with netfilter-persistent save. Schedule a rollback before each change.
- Solved when: The next server manager assessment no longer reports the finding.

### `security_check:broad_vpn_ipv6_input_acceptance`

**All IPv6 traffic from the control interface is accepted**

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

### `status:*`

**Problem in the unit's status report**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- How to fix: The per-minute status report found this problem; the message has the measured value. Find the cause with read-only checks, fix it within the unit's policy, or escalate with what you found and what is needed.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:sql_connections`

**Many SQL connections are open**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- Evidence collected first: `sql_connections` (escalates after 2 assessments without progress)
- How to fix: MariaDB refuses new connections at max_connections (151 by default). The diagnostic groups connections by user, database and state. Many Sleep connections with long idle times mean a program opens connections and does not close them: find that program (by its database user) and restart it, or lower wait_timeout so idle connections close sooner. Do not raise max_connections to hide a leak.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:sql_threads`

**Many SQL threads are running at once**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- Evidence collected first: `sql_connections` (escalates after 2 assessments without progress)
- How to fix: Many queries run at the same time. The diagnostic shows which user and command they belong to; a long-running group usually means a slow query or a stuck worker. Restart the stuck worker; report slow queries with the table involved.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:system_update`

**The system has not been updated for a long time**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- How to fix: Check why updates stopped (apt-get update errors, a held package, a disabled timer) and fix that, then install the updates under the owner's policy.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:server_load`

**Server load is high**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- Evidence collected first: `top_processes` (escalates after 3 assessments without progress)
- How to fix: top_processes lists the processes behind the load. Restart a runaway TaraSec worker; report anything else with the program and its user. Disk and log checks do not explain load.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:cpu_usage`

**CPU usage is high**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- Evidence collected first: `top_processes` (escalates after 3 assessments without progress)
- How to fix: top_processes lists what uses the CPU. Restart a runaway TaraSec worker; report anything else with the program and its user. Disk and log checks do not explain CPU use.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:cpu_io_wait`

**The CPU waits for the disk**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- Evidence collected first: `top_processes` (escalates after 3 assessments without progress)
- How to fix: High I/O wait means processes wait for the disk. top_processes shows which programs are busy (state D is waiting for I/O). Report the program and its user; a full disk is a separate issue.
- Solved when: The next per-minute status report no longer lists the problem.

### `status:active_users`

**Several users are active**

- Action: `send_inhouse_ai`
- Raised by: status_issues.pm: per-minute status report (crontasks.pl)
- How to fix: Check who is logged in or active and whether that is expected for this unit. Escalate to the owner if any session is unknown; never end sessions yourself.
- Solved when: The next per-minute status report no longer lists the problem.

