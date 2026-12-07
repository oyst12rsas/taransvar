# Standard upgrade

The default command runs unattended, role-aware staged maintenance:

```bash
cd ~/taransvar
sudo ./tarasec upgrade
```

On first use it reuses saved maintenance roles, or detects the local database and
explicit IS_GATEWAY setting, enables the daily 03:00–03:10 Europe/Oslo timer, and
checks the current rollout immediately. Later invocations run that same check
without role, mode or per-component prompts. Merely having tarasecfw.conf does
not identify a gateway. Database/Gatekeeper tasks are omitted on protection-only
nodes. This maintenance scope does not reconfigure network or central-server roles.

A manual invocation skips the quiet-activity and idle-session checks. It also
selects the newest offered `main` revision when the central gate otherwise
permits only the older stable fleet revision, and runs tasks marked
`being_tested` on the requested node. The central pause, failed-candidate hold,
AI collaboration freeze, and local prerequisites still apply. Scheduled fleet
runs and invocations with `--automatic` keep the quiet-activity, inactive-session,
freeze and promotion checks. Test-cohort nightly runs continue to skip activity
checks and the collaboration freeze. Local tasks marked for manual installation
or local testing remain withheld. A held check reports its reason instead of
asking for a terminal decision. Initial secrets and manager/key enrollment remain
explicit setup.

`--plan`, `--status` and `--help` remain read-only. `--enable-daily` configures
the same scheduler without an immediate run; `--roles` can set the first scope.
Saved roles require `--enable-daily --assign-roles --roles ...` to change.
Existing Never exclusions are retained during initial automatic enrollment.

The older interactive setup workflow is available explicitly with
`sudo ./tarasec upgrade --interactive` on an unenrolled installation. The
mode/risk prompts and guided setup described below refer to that workflow.


Central AI approval waits for up to five minutes using a monotonic deadline.
The terminal first shows the browser URL, machine nickname and approval steps.
Ctrl+C during this wait postpones AI activation and continues the remaining
upgrade steps; it does not cancel the website request. Approve later and rerun
the upgrade to resume. Unattended runs do not wait for browser interaction.

Database upgrades first compare the live schema version with this checkout.
An already current schema is recorded without another database dump or migration.
When migration is needed, free space must cover a conservative size estimate and
a 256 MiB reserve before dumping. A dump is published as taransvar.sql only after
success; interrupted or failed dumps created by this run are removed. Completed
recovery backups are preserved. No migration runs after a failed backup.
With MariaDB's dump client, the backup keeps every table definition but leaves out
the rows of the bulk telemetry tables `traffic`, `partnerRouterStatusLog` and
`syslog`, and the space estimate excludes them too. Those rows have their own
retention and archive path and dominate the database size, so this lets upgrades
run on small disks. A client without `--ignore-table-data` (for example older
MySQL) keeps the full dump and full space estimate.

At model setup, **blank selects the TaraSec system** (including at the Flowise
prediction URL prompt); **none postpones**. A custom Flowise HTTP(S) prediction
URL or direct OpenAI configuration remains available. Explicit custom HTTP uses
an insecure transport flag and prints a warning; central enrollment always uses
HTTPS without redirects. Existing complete custom connections are retained.
The default creates a node-specific AI activation request on the existing
Google/TOTP agent approval page. After approval, rerun the upgrade to retrieve
the grant, test the connection and activate the local agent. The central Flowise
key stays on the website; the node uses its existing enrollment token. Central
model configuration must be installed once by the site administrator. Missing
central configuration is reported separately from pending operator approval.

When the AI agent lacks a model connection, an interactive upgrade now offers
guided Flowise or direct OpenAI setup. API keys are entered without echo and
stored with mode 0600; existing complete settings are reused. Unattended runs
remain pending and request an interactive upgrade instead of asking for secrets.
The chosen deployment mode is retained and a non-executing model check precedes
activation. After activation, disk-pressure housekeeping runs installed logrotate
rules and, if pressure remains high, clears downloaded APT packages. It never
removes installed packages, database data or upgrade/recovery backups. Both
housekeeping operations run under the agent's existing mode, threshold, cooldown
and audit controls, independently of model-call budget.

The **AI operations agent** step detects an existing installation. A missing
agent requires installation confirmation, even in demo mode; unattended runs
skip first installation. After installation or update, the upgrader tests the
configured model connection and decision protocol without executing returned
actions, copies the selected demo/production mode into the agent policy, and
enables its recurring timer. Production upgrades still require confirmation.
Other local policy settings and action-specific readiness checks remain in force.
Missing model configuration or a failed probe is recorded as partial, pending
activation, with instructions to configure the endpoint/key and rerun. No model
credentials are printed. A standalone installer still only installs files.

Run on the server being updated, from a reviewed TaraSec checkout:

```bash
cd ~/taransvar
sudo ./tarasec upgrade
```

The interactive setup workflow installs the `tarasec` command and defaults to
Demo on unconfigured nodes. It proceeds directly to the component steps.
Use `--interactive --mode production` to explicitly request a mode change on
nodes using interactive maintenance. The default staged maintenance command
uses its separately assigned policy. Keep this checkout
at the same path; the command points to it. Normal upgrades fetch `origin/main` and fast-forward a clean `main` checkout
before offering feature changes. Local edits, detached checkouts and unpublished
or divergent commits stop the automatic update. Git runs as the checkout owner
when invoked through sudo. Fetch failure stops the upgrade; it does not silently
install stale code. After fetching, the command restarts its updated launcher.
It does not certify production readiness. Use `--no-pull` to deliberately use the
current checkout offline or test a reviewed feature branch. `--plan`, `--status`
and `--help` never fetch or modify source.

```bash
sudo tarasec upgrade --no-pull
sudo tarasec upgrade --plan
sudo tarasec upgrade --status
sudo tarasec upgrade --interactive --review-declined
sudo tarasec upgrade --interactive --roles database,gateway --mode production
```

For explicit interactive setup, upgrade approval follows the selected mode:

| Mode | None / low / medium risk | High or unclassified risk |
|---|---|---|
| Demo | Apply automatically for testing | Ask for confirmation |
| Production | Ask for confirmation every time | Ask for confirmation every time |

Choosing Demo is the authorization for bounded automatic test upgrades, including
new eligible components. The old `automatic_enabled` opt-in flag is ignored.
Production never reuses a previous Yes as authorization for another upgrade and
rejects `--automatic`, even if an older installation retained that flag.
Explicit **Never** choices remain excluded until `--review-declined`; **No**
postpones an interactive choice until a later run. A required mode/role change
still needs confirmation. High-risk access changes retain their live recovery
and credential prerequisites.

Built-in minimum risks are low for the Perl runtime/Gatekeeper, medium for
reviewed additive DB migrations/managed Taralink/operations-worker deployment,
medium for refreshing existing Google integration, and high for new Google
enrollment and SSH keys, closure or port/honeypot changes.
`release.json` may raise a component's risk for a particular release; it cannot
lower an access control's minimum. Unknown or invalid ratings default to high.
Security/important/routine **notice severity is urgency**, not deployment risk.
A routine notice can still concern a high-risk change requiring confirmation.
Low-risk dependents wait for required schema/runtime prerequisites; they do not
automatically bypass a high-risk or Never-declined dependency.

Database, runtime, managed Taralink and Gatekeeper deploy first, followed by the
operations worker and optional access controls. Add future bounded components to
the explicit feature registry and risk policy. Results record risk, source
revision and whether authorization was demo policy or fresh user confirmation.

The interactive command coordinates existing reviewed installers. It does not
run the broad legacy OS installer or experimental kernel compiler automatically.
Kernel builds and initial hotspot/network provisioning remain separate pending
safe verified upgrade adapters. Production disables the legacy independent DB-migration timer. The standalone
schema migrator also requires confirmation in Production; unattended timer calls
cannot bypass it. Other system package-maintenance policies are unchanged.

The managed rollout has a separate low risk telemetry task before database
migrations. It installs the kernel-log and conntrack collector scripts and
their systemd services on non-central nodes, even when a later database task
fails. The runtime installer also refreshes these files. Both paths check the
local `setup.isGlobalDbServer` value before enabling the workers, and repeated
healthy installs do not restart them. The central database server skips these
packet collectors. Verify a node with:

```sh
sudo systemctl status worker_read_dmesg.service worker_conntrack.service --no-pager
sudo journalctl -u worker_read_dmesg.service -u worker_conntrack.service -n 80 --no-pager
```

An upgrade does not rewrite the gateway firewall or remove broad VPN INPUT
rules. Those changes can interrupt management access and require a reviewed
firewall plan plus verified recovery access.

## Modes

`/etc/tarasec-deployment-mode` is a root-owned, world-readable policy file with
`demo` or `production`. Gatekeeper displays it. Legacy hosts without this file
remain **unconfigured**, retaining previous demo behaviour until enrollment.
Malformed/unreadable policy fails closed at guarded demo endpoints.

Production disables demo API/controllers, including direct Gatekeeper demo
includes and simulated infection requests, without disabling real infection
reporting. A production transition explicitly deploys the guarded web tree when
Gatekeeper is installed, preserving existing `dbfunc.php` credentials. It refuses
active demo sessions/infections and enabled demo workers or a configured honeypot
demo port: finish/release those demos before retrying. No history is deleted.
Static presentation assets may remain accessible; their control APIs are blocked.
Production mode is an operating policy, not a claim of production certification.

Mode changes require confirmation and do not weaken administrator authentication.
Run the upgrade on every participating server; one host's mode does not configure
the others. Existing standalone demo tools outside the web tree must be retired
or disabled separately before production use.

## Recovery and verification

Private backups, feature results and an append-only event list live under
`/var/lib/tarasec/upgrade/`. Concurrent runs are locked. A failed prerequisite or
installer stops further features and is retried by rerunning the same command.
Interrupted features remain `running`, never falsely `completed`. Backups are
made before web/runtime replacement and before configuration changes. A complete
logical database dump must succeed before the additive schema migration runs.
Restore configuration files from the printed backup path after inspecting them;
restore the SQL dump with a DBA's supervision. Restore is deliberately not
performed automatically after partially applied DDL.

Managed database failures identify the failing stage and exit code in the
central status. Bounded subprocess output is retained locally, root-readable
only, at `/var/lib/tarasec/upgrade/last-daily-error.json` for diagnosis; it is
not sent to the central server.

Local DB credentials in web `dbfunc.php` are preserved. Non-credential runtime
and web files are overwritten from the reviewed checkout; local customizations
must be reviewed before accepting those features. No files are deleted.

Google enrollment preserves existing identities and grants. SSH gate enablement
requires an independent console and operator confirmation of tested Google/TOTP
opening. Signing in alone does not open SSH. New connections remain subject to
the existing source restrictions and temporary window; no bypass is added.
See [Google SSH](google-ssh.md) for live acceptance and recovery checks.

Public-key installation adds one validated public key for a selected local user;
it does not disable passwords or prove a remote login. The honeypot adapter uses
the existing failsafe installer and intentionally stops with rollback armed;
verify a **new** SSH login and finish its printed checks before cancelling
rollback. It is reported as pending verification, not completed.

Repository tests do not establish working MFA, SSH recovery, live DB restoration
or production network behaviour. Those checks must be performed on each host.

## Network upgrade warnings and automatic maintenance

Every full minute heartbeat now carries `software`: the minimum **deployed**
release version across components required for this host's roles, plus individual
component revisions/results. `release.json` defines the monotonic integer release
and applicable components. Bump its version when publishing a coordinated release;
never reuse a release number for different requirements. Pulling source does not
advance installed versions. Failed/interrupted component updates report version 0
until successfully retried. This is deployment accounting, not file-integrity
attestation or independent end-to-end network acceptance.

The DB evaluates `html/upgrade-notices.json` (or the administrator's optional
`/etc/tarasec/upgrade-notices.json` override, readable by the web server). A notice
has a stable id, minimum release, affected roles, severity (`security`, `important`,
`routine`), a short note and a network-impact explanation. At most eight notices
are accepted; note/impact lengths are bounded to 192/128 bytes. Never store tokens,
private diagnostics or commands in notices. Example:

```json
{"notices":[{"id":"protocol-compatibility-2","minimum_version":2,
"roles":["gateway","node"],"severity":"important",
"note":"Update the cooperative protocol parser.",
"network_impact":"Older senders may not interoperate with updated receivers."}]}
```

Security and important notices make a unit's TaraSec upgrade dot **red** until a
fresh heartbeat reports the required deployed release. Routine notices are yellow.
An unreported version cannot count as current. Gatekeeper reevaluates notices at
view time, so notices also affect offline/legacy units immediately; heartbeat age
remains a separate indication. Unit details explain the version, required release,
note and network impact. These maintenance dots do not mark traffic infected.
No database migration is needed: version/evaluation data use the existing status
JSON and heartbeat history. The agent's upgrade issues use the existing Issues
lifecycle and history when that agent is installed.

On each node, run the standard upgrade once to install the new minute runtime
and operations worker and confirm the host mode/roles. Demo automatically handles
eligible upgrades without a separate opt-in. The operations worker must be running
under Demo maintenance with a trusted activity probe. A disabled worker or explicit
inspection-only agent policy is not silently enabled or expanded. Production
notices remain **awaiting confirmation**, with the instruction to run
`sudo tarasec upgrade`; its feature prompts provide fresh approval for each update.

Only the primary configured DB heartbeat response supplies the local advisory
receipt; secondary DBs cannot overwrite it. A receipt is valid for 180 seconds.
The agent updates without a model call in Demo mode, with matching agent policy,
a trusted root-owned launcher/checkout, quiet demo/traffic evidence and idle
interactive-session evidence. Unknown activity blocks it. Attempts are limited to
three per UTC day with a one-hour cooldown. A DB notice can request attention but
cannot specify a command, Git remote, commit, manager, feature or execution grant.
The existing registered-router/IP and private-network heartbeat trust model is
unchanged; notices are not cryptographically signed release approvals.

The fixed action is `tarasec upgrade --automatic`. It is Demo-only and fetches
normal `origin/main`, then applies eligible none-through-medium risk adapters,
including new bounded components for testing. Existing current component revisions
are skipped. Higher-risk and unknown adapters require interactive approval. This
path never changes SSH enrollment/windows/keys/ports, mode/roles or Never choices.
A high-risk prerequisite holds its dependents until that prerequisite is manually
upgraded. Production refuses this path regardless of any historical opt-in, past
Yes, or agent request. Every automatic component also rechecks Demo mode before
execution. Failed eligible components remain retryable within the same budgets.

Successful command exit leaves **verification pending**. The next successful
heartbeat/DB assessment must confirm the installed release before the agent marks
the issue solved. A stale/missing/invalid receipt never clears an issue. New DB
notices, changed network compatibility and unsupported target releases remain
visible; operators can inspect `tarasec upgrade --status` and Gatekeeper Issues.
Backups and results are kept locally; raw upgrade output is not sent to a model.
A failed/partial upgrade stays red and is retried within the same policy/budget.

### Existing Google login during upgrades

The upgrader detects both legacy Gatekeeper configuration
(`/etc/tarasec/gatekeeper-google.php`) and existing node enrollment/identity. It
reports an existing setup as a **refresh**, not a new Google login installation.
This refresh is medium risk and runs without an upgrade prompt in Demo mode;
Production still confirms each update. The Google client configuration, manager
grants, node token and SSH policy are retained. Gatekeeper-only login does not
enroll the DB server as a node manager. Existing approval workers are refreshed
with `--no-enrollment --update-only`, preserving active/inactive scheduling.
If existing configuration disappears before execution, an unattended refresh
stops rather than falling back to enrollment. A new Google manager enrollment
remains high risk and requires explicit confirmation and account details.

An existing node token alone does not prove the separate approval worker is
configured. If worker access/manager policy or its public nickname is missing,
the Google refresh reports the exact missing prerequisites, leaves that worker
unchanged, and continues other upgrades. A successful Gatekeeper refresh remains
separate from worker setup. The Google feature is recorded as partial, with its
worker version unverified; `--status` and the heartbeat retain the warning, and
Gatekeeper displays a yellow configuration warning after required releases are
current. It does not infer manager grants, create enrollment, enable a service or
claim that an incomplete worker was upgraded. Actual installer failures after
prerequisite validation still stop the upgrade.

### Help at access-control prompts

Before asking for approval, access-control steps explain the checks in context.
The SSH-window step displays this server's configured public nickname and its
approval-service page, explains Google/TOTP opening and independent VM/physical
console recovery, and tells the operator when to type VERIFIED. Signing in alone
does not open SSH.

The administrator key belongs to the computer used to connect **from** (for
example Acer), while the target username belongs to the server. On the
administrator computer, run `ls ~/.ssh/*.pub`, then `cat` the chosen `.pub` file.
Paste the complete public-key line at the server's prompt; file transfer is not
required. Alternatively enter a public-key file path already present on the
server. A `~/` path is expanded against the selected server account's home, even
under sudo. Private keys and multi-key files are rejected; the displayed
fingerprint can be compared with `ssh-keygen -lf` on the administrator computer.
If no key exists, create one on that computer with `ssh-keygen -t ed25519`.
Adding a public key leaves password policy unchanged; verify a new SSH login.

### Input help and correction

Help is repeated at the actual SSH-window/public-key prompts, after the feature
approval, so operators do not need to find earlier terminal output. Enter `?` or
`help` for the instructions again. Verification words are case-insensitive but
must spell VERIFIED correctly: a typo retries and never counts as confirmation.
Enter `no`, `skip`, or a blank verification answer to postpone the step and
continue the remaining upgrades. Mode, username, key-file/key-content and port
input can be corrected without restarting the whole upgrade. A blank key/account
answer postpones key installation. Ctrl+C deliberately stops the run.

Verification and key validation happen before changing SSH access or installing
a key. The honeypot recovery check now also precedes writing its port settings.

### Refreshing an existing SSH honeypot

The upgrader compares the effective sshd port and live listener with the desired
admin port and existing honeypot installation. A refresh uses `--refresh-only`: it
revalidates readiness, replaces honeypot files and restarts only an already active
honeypot. It does not rewrite sshd, open temporary firewall access, arm/cancel
rollback or replace a recovery snapshot. An inactive honeypot remains inactive.
An explicit first deployment can start the requested honeypot while leaving an
already configured admin SSH listener intact. Only a real port migration uses
the two-port transition and console verification.

An already armed rollback timer blocks all new installer runs until recovery is
verified from the independent console. Restore its saved state with
`sudo systemctl start tarasec-ssh-rollback.service`, verify the service result,
expected SSH/honeypot listeners, firewall policy and a new authorized SSH login.
Only after successful verification cancel the leftover timer; never replace an
unverified recovery snapshot by rerunning migration. Listening sockets alone do
not prove that the Google gate is enforced or a new login works.

Migrations refuse a configured or observed Google SSH gate rather than inserting
temporary ACCEPT rules that could bypass it. Non-gated migrations arm rollback
before stopping the honeypot or changing firewall access. Listener checks consume
all output (avoiding pipefail/SIGPIPE false failures) and wait for startup. An
effective-port mismatch or socket ListenStream override still requires console
diagnosis; a failed listener check is not automatically treated as success.

### Require both SSH key and account password

The `ssh-auth` step checks the effective SSH policy for the invoking administrator. `AuthenticationMethods any` produces a warning and offers `yes/no/never`. This high-risk step always requires confirmation, even in demo mode; `never` can be reconsidered with `--review-declined`. An effective `publickey,password` policy skips the offer. Custom policies are reported and require manual review.

Yes asks for the administrator account, requires a set account password and confirmation of a tested key login and independent console recovery. It backs up its managed drop-in, arms a ten-minute rollback, validates SSH syntax and effective policy, then reloads SSH. The operator must test a new connection with connection sharing disabled and confirm that both the key and server account password were required. Only then is rollback cancelled. Refusal or interruption restores the previous drop-in immediately; loss of the terminal leaves the recovery timer armed. Google/TOTP opening, SSH ports and firewall rules are preserved. A private-key passphrase is not the server account password. This applies to new connections; existing sessions remain available during verification.

### Activity observer readiness and repair

The operations upgrade now verifies its configured authenticated demo collector and starts/restarts the continuous activity observer after successful verification. A missing URL or unavailable feed is explicitly reported as pending activity configuration, even if model activation succeeds. Existing minute reports and a zero-client summary do not populate this separate observer contract. No missing response is treated as an inactive demo.

Run `sudo tarasec upgrade` normally. The operations step checks activity readiness before testing the model connection. It reuses existing feed settings without another prompt; when the URL is missing, the interactive upgrade includes feed enrollment in the normal flow. Enter preserves existing settings, and `none` postpones. HTTPS is the default; explicitly entered literal NetBird/loopback HTTP URLs require their corresponding verified route. See `docs/OPERATIONS_ACTIVITY_DEPLOYMENT.md` for central source-IP enrollment and secure key transfer. Missing enrollment remains an explicit operations issue, never presumed inactivity. The former `--configure-activity` option remains compatible for older instructions but is not required.

Reboot reports now distinguish a missing/stale observer, missing demo URL/key, HTTP failures, active demos, routed traffic and a quiet period still accumulating. Collector diagnostics exclude raw exception strings and credentials. Session activity and demo-feed failures are reported together rather than one hiding the other.

During every agent cycle, activity readiness is sampled before model budget checks and reboot maintenance. In demo/production maintenance modes, a configured but stopped observer is enabled/started and a stale running observer is restarted, with attempts limited to once per five minutes. A healthy observer is not restarted, so continuous quiet time is preserved. Fresh incomplete samples retry within the observer itself. Custom probes retain their owner-managed lifecycle; inspection mode does not change services. Activity-monitoring issues are reported even when no reboot is pending. This uses the installed source-IP-bound feed credentials; it does not create credentials or assume the absence of client traffic proves the absence of all demo sessions.

For systemd-managed TaraLink installations, the minute reporter skips its legacy combined kernel/link startup call when the management marker or a standard `taralink.service` unit is present. This preserves systemd ownership even during intentional service stops or an upgrade. The repository firewall script is executable so local permission workarounds are unnecessary.

The boot-time `startup.pl` uses the same systemd ownership guard as the minute reporter; neither invokes the legacy combined startup when TaraLink is managed by systemd.

Activity setup now discovers `/script/operationsActivity.php` from the existing
`DBSERVER` in `/etc/tarasecfw.conf`, without asking for a feed URL. Existing feed
configuration takes precedence. A literal NetBird address uses the existing HTTP
overlay transport with the collector's required wt0 route check; other addresses
use HTTPS. A local TaraSec database uses the loopback enrollment helper. Missing
node keys still require secure enrollment; an unknown central address or unavailable
authenticated feed remains pending and cannot establish inactivity.

Central loopback enrollment requires `setup.isGlobalDbServer = 1`; the presence
of a local TaraSec database does not establish this role. Unknown role remains
pending. On confirmed non-central nodes, the mistakenly generated loopback
setting is replaced using DBSERVER and a separately enrolled central node key;
the local loopback token is never reused as a remote credential.

For enrolled NetBird nodes using tarasec.org, activity keys are now generated
and registered automatically using the existing node identity over HTTPS. No
key-file prompt or manual transfer is needed. Update the approval host's
`ops/agent/activity.php` and the central DB web files first; see
`OPERATIONS_ACTIVITY_DEPLOYMENT.md`. Missing services remain pending.

## Core node and optional functions

The standard TaraSec core consists of tarakernel, taralink, the local MySQL/MariaDB
database, Gatekeeper and server protection (Google/TOTP administrative access and
AI maintenance). Gateway/routing, hotspot and central coordination are additional
functions; application workloads can coexist with the core.

The interactive upgrade inventories core presence and observed optional settings
before confirmation. Presence does not prove service health, functioning login
enforcement or verified forwarding. A firewall configuration file alone does not
establish a gateway role. Existing internal role keys are retained for compatibility.
This upgrader updates an existing installation; absent components require initial
setup, and existing workloads are not silently replaced.

Activity discovery reads setup.globalDb1ip, the same Global DB 1 displayed by
Gatekeeper. On a node with a local database, an unavailable or invalid Global DB 1
remains pending rather than falling back to stale DBSERVER. Protection-only legacy
installations without a local database retain their existing DBSERVER fallback.
Google enrollment precedes AI operations activation, so a new server establishes
its web identity before requesting model or activity approval.


## Daily desired-state maintenance and staged releases

The default standing daily policy supersedes the old per-step risk prompts on an
enrolled node, in both demo and production. It is separate from model-driven AI
operations: no model call or model budget is required. It retains assigned roles,
activity/session checks, backups and existing SSH reopening requirements.

Enroll the central DB server once, from the reviewed checkout:

```sh
sudo tarasec upgrade --enable-daily
```

This installs the root-owned controller and timers. On the central server it also
bootstraps the small management-plane web update and creates a paused rollout
policy. Open **Setup → Upgrade rollout** in central Gatekeeper as an administrator,
select test-unit IPv4 addresses, then save/resume. Roquefort can be the first test
unit; selecting test units is explicit, never inferred from the hostname or demo
mode. Other nodes use the same one-time enrollment command. Unassigned units reuse detected maintenance scope unless `--roles` is supplied. Existing roles are reused; future
changes require `--enable-daily --assign-roles --roles ...`.

The daily window is **03:00–03:10 Europe/Oslo**, including daylight-saving changes.
Units which were off catch up through the persistent timer. A busy unit (demo,
traffic, active session, or another upgrade task running) tries again after one
hour until it is no longer busy. Busy is not a failure and does not hold other units. Busy units defer,
rather than disrupting demos, forwarded traffic or recently active sessions.
A small root health checker runs every minute, independent of the model, and
checks eligible services, schema and local Gatekeeper HTTP response. These bounded
checks do not establish end-to-end tagging correctness or replace local testing.

Release task states live in `release.json.managed_tasks`:

| State | Automatic behavior |
| --- | --- |
| `ready` | Eligible for the staged normal routine. Install missing supported components or update changed ones. |
| `being_tested` | Run only on the centrally designated test computers. Other units skip it and show a red task flag if work is outstanding. |
| `requires_manual_installation` | Do not run automatically; show outstanding work with a red upgrade dot. |
| `requires_local_testing` | Do not run automatically; show outstanding local testing with a red upgrade dot. |

An absent or unsupported task is never converted into a command. New task IDs
need a reviewed typed adapter; unknown IDs are flagged for manual installation.
An unchanged, verified working component is not reinstalled. The controller uses
component content fingerprints, recorded source revisions and effective checks;
a downloaded source revision alone does not count as an installed release.
A `verified` rollout receipt covers eligible tasks only: withheld tasks remain red.
Initial database credentials, administrator public keys, recovery verification
and workload-specific integrations can be real prerequisites. They are flagged
without terminal prompts. For example, an existing Cowrie listener is not replaced,
and a ready taralink task cannot silently install an experimental kernel module.

The central service pins exact Git revisions. Only test units may nominate a new
candidate. Fleet units receive the previous promoted revision until the new one
has accumulated **23 continuous hours** (so a candidate that becomes healthy in
one nightly window can promote in time for the next one) in which enough test units (setting
*Test units that must be healthy*, default **2**, never more than are assigned)
send fresh, healthy reports and fresh post-deployment health evidence. Other test
units may be offline or behind without blocking promotion, but a failed upgrade on
any test unit holds the fleet. The next daily fleet window deploys it.
Pending setup, missing/stale reports, stale health samples or wrong-generation
receipts cannot promote a candidate. A test failure holds the
fleet only. Test units keep running: they retry the candidate at each daily run,
report every failure (unit, version, part and reason, listed on the Upgrade rollout
page), and may nominate a newer revision that fixes it. The fleet continues only
after each failing unit reports fresh healthy evidence and a new full observation
period passes. A failure that recovers between two reports also restarts that period.
Health failures are rechecked every minute; a failed installation clears only through
another upgrade run. **Discard failed candidate and test latest** still resets the
generation and starts testing again. **Pause all upgrades** prevents
subsequent dispatch, but cannot undo an installer already running.

Scheduled fetching does not execute newly fetched `main`. The fixed installed
controller asks for its gate first and exports only a pinned revision which is an
ancestor of the assigned repository's fetched main. Archive links/devices are
rejected. An eligible verified runtime update refreshes the installed controller.
The older notice-driven automatic adapter is disabled on enrolled units. Releases
with a managed task catalog also refuse the legacy automatic selector on
unenrolled units and flag one-time enrollment as required, so no old automatic
path can bypass staging. Explicit manual behavior remains for unenrolled nodes.
Failed installer output is retained in a bounded root-only diagnostic file; raw
output and credentials are not published through the status report.

Deployment status is reported through the existing minute report. The TaraSec
upgrade dot and unit issue details show withheld tasks, pending prerequisites and
failed checks. Use the central web page for pause/reset instead of logging into
individual units. This release has automated regression coverage; live test-unit
enrollment, complete observation-period promotion and real fleet deployment still
require deployment verification. No units are enrolled merely by merging code.


## Approval-worker updates, including SSH countdown reporting

The standard Google integration step updates the existing approval-worker bundle
using the maintained installer in update-only mode. The upgrader verifies the
installed Python files against the assigned release before recording completion.
This includes the fast poller and the checked SSH expiry reported with execution
receipts; a separate installer command is not required for enrolled daily nodes.

Google worker maintenance is included for node, gateway and database profiles.
Daily maintenance checks the installed bundle as well as worker health, so an old
or changed installed poller cannot be skipped merely because a saved release
receipt matches. A current, healthy and unchanged bundle is left alone. Existing
cohort selection, pause, activity checks and the 24-hour promotion gate still apply.

Missing local manager policy remains pending configuration. Automatic maintenance
never guesses manager addresses or replaces the authorized roster to satisfy this
prerequisite. Deploy the companion hosted approval API/UI before rolling out the
immediate SSH countdown worker update. Actual end-to-end timing still needs a live
opening test after deployment.


## Central server selected as a test unit

The central server uses its local activity endpoint and its own
setup.networkStatus/networkStatusChecked report; it need not configure a global
DB destination or report to a partner. Old setup.adminIP/globalDb values are not
used as its rollout identity.

Central bootstrap and local maintenance observe actual assigned IPv4 interface
addresses with ip -j -4 address show, and publish a root-owned data-only catalog
outside the web root. An authenticated loopback caller matches a selected test
address from that local catalog. If no local address is selected it remains a fleet
unit. Selecting multiple aliases of this same central server is ambiguous and
requires choosing one. Remote callers retain their authenticated source address.

Deploy with the maintained central bootstrap (upgrade --enable-daily), then rerun
upgrade. Missing/untrusted identity metadata and stale health reports cannot establish
test readiness. No database network configuration, reporting destination, selected
test units, pause, failure hold or observation-period policy is changed.

## Resume operations activation without repeating the upgrade

If status shows `operations: partial`, run on that same server:

```bash
clear
# Machine: the server whose operations activation is partial (for example dbserver1)
cd ~/taransvar
sudo ./tarasec upgrade --configure-operations
```

This command resumes the existing model/activity configuration and probes the
model before enabling the agent timer. It does not reinstall code, change host
mode/roles, or modify SSH policy. It requires root and an interactive terminal,
respects a p…4687 tokens truncated…', owner, '--', *cmd]
    return run(cmd, env=dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1'), **kwargs)


def export_release(policy, revision, destination):
    if not SHA.fullmatch(revision): raise ValueError('Invalid release revision')
    # A central reply cannot select arbitrary code: it must be in this repository's main history.
    git(policy, 'merge-base', '--is-ancestor', revision, 'refs/remotes/origin/main', capture_output=True)
    source = Path(policy['source_repo']).resolve()
    owner = pwd.getpwuid(source.stat().st_uid).pw_name
    cmd = ['git', '-C', str(source), 'archive', '--format=tar', revision]
    if owner != 'root': cmd = ['runuser', '-u', owner, '--', *cmd]
    archive = subprocess.run(cmd, check=True, capture_output=True, env=dict(os.environ,GIT_NO_REPLACE_OBJECTS='1')).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar.getmembers():
            if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                raise ValueError('Release archive contains unsupported links/devices')
        tar.extractall(destination, filter='data')


def gate(policy, offered, version):
    from operations_agent import run as collector_run, trusted
    from operations_collectors import validate_feed_url
    cfg = json.loads(trusted('/etc/tarasec/operations-activity.json').read_text())
    validate_feed_url(cfg, collector_run)
    token = trusted(cfg['demo_key_file']).read_text().strip()
    url = cfg['demo_url'] + '?' + urllib.parse.urlencode(dict(rollout=1, revision=offered, version=version))
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs): return None
    request = urllib.request.Request(url, headers={'X-TaraSec-Operations-Token': token})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=10) as response:
        raw = response.read(16385)
    if len(raw)>16384: raise ValueError('Oversized rollout response')
    answer = json.loads(raw)
    if answer.get('complete') is not True or not 0 <= time.time()-answer.get('checked_at', 0) <= 30:
        raise ValueError('Rollout evidence missing or stale')
    rollout = answer.get('rollout')
    if not isinstance(rollout, dict): raise ValueError('Central rollout service not installed')
    return rollout


def quiet(policy):
    from operations_reboot import session_activity
    from operations_agent import run as safe_run, trusted
    data = json.loads(trusted('/run/tarasec-operations/activity.json').read_text())
    if (data.get('complete') is not True or data.get('active_demo') is not False
            or data.get('meaningful_traffic') is not False
            or not 0 <= time.time()-data.get('checked_at', 0) <= 30
            or data.get('quiet_for_seconds', 0) < policy.get('quiet_seconds', 300)):
        return False
    return not session_activity(safe_run, {'reboot_session_idle_seconds': 300})['blockers']


def feature_plan(policy, release, cohort='fleet'):
    tasks = release.get('managed_tasks', {})
    if not isinstance(tasks, dict): raise ValueError('Invalid release task catalog')
    allowed = {'ready','being_tested','requires_manual_installation','requires_local_testing'}
    if any(not isinstance(name,str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',name) for name in tasks):
        raise ValueError('Invalid task identifier')
    if any(value not in allowed for value in tasks.values()): raise ValueError('Unknown task deployment state')
    selected, skipped = [], []
    for name in CORE:
        if name in policy.get('excluded_features', []): continue
        if name in ('database', 'gatekeeper') and not set(policy['roles']) & {'database', 'gateway'}:
            continue
        status = tasks.get(name, 'requires_local_testing')
        if status == 'ready' or (status == 'being_tested' and cohort in ('canary', 'manual')):
            selected.append(name)
        else: skipped.append({'component':name, 'state':status})
    # New tasks require an implemented adapter; unknown IDs can never become commands.
    for name,status in tasks.items():
        if name not in CORE:
            skipped.append({'component':name,'state':'requires_manual_installation'})
    return selected, skipped


def fingerprint(repo, name):
    digest = hashlib.sha256()
    paths = PATHS.get(name, ())
    for path in sorted(p for p in repo.rglob('*') if p.is_file() and not p.is_symlink()):
        relative = path.relative_to(repo).as_posix()
        if any((relative.startswith(prefix) if prefix.endswith('/') else fnmatch.fnmatchcase(relative,prefix)) for prefix in paths):
            digest.update(relative.encode()); digest.update(path.read_bytes())
    return digest.hexdigest()


def component_unchanged(policy, old, revision, name, digest):
    if old.get('managed_fingerprint')==digest: return True
    previous=old.get('installed_revision','')
    if not isinstance(previous,str) or not SHA.fullmatch(previous): return False
    paths=PATHS.get(name)
    if not paths: return False
    try:
        return not git(policy,'diff','--name-only',previous,revision,'--',*paths,capture_output=True).stdout.strip()
    except (OSError,subprocess.SubprocessError): return False


def active(*units):
    return any(subprocess.run(['systemctl', 'is-active', '--quiet', unit],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0 for unit in units)


def healthy(name, u, policy):
    if name == 'tarakernel': return Path('/sys/module/tarakernel').is_dir()
    if name == 'telemetry':
        try:
            result = run(['python3', u.REPO/'misc/install_telemetry_workers.py', '--check'],
                         capture_output=True, timeout=30)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError): return False
    if name == 'runtime':
        if not Path('/root/taransvar/perl/crontasks.pl').is_file(): return False
        try:
            result = run(['python3', u.REPO/'misc/install_telemetry_workers.py', '--check'],
                         capture_output=True, timeout=30)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError): return False
    if name == 'database':
        try:
            client = shutil.which('mariadb') or shutil.which('mysql')
            if not client:
                return False
            value = run([client, '--batch', '--skip-column-names', 'taransvar', '-e',
                         'SELECT dbVersion FROM setup LIMIT 1'], capture_output=True).stdout.strip()
            versions = re.findall(r'^#version\s+(\d+)\b', (u.REPO/'misc/install.sql').read_text(), re.M)
            return value.isdigit() and int(value) == max(map(int, versions))
        except (OSError, ValueError, subprocess.SubprocessError): return False
    if name == 'taralink': return active('taralink.service')
    if name == 'gatekeeper':
        if not Path('/var/www/html/gatekeeper/index.php').is_file() or not active('apache2.service','nginx.service'): return False
        try:
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self,*args,**kwargs): return None
            with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open('http://127.0.0.1/gatekeeper/index.php',timeout=5) as response:
                body=response.read(65536)
                return response.status==200 and b'tarasec-product' in body and not body.lstrip().startswith(b'<?')
        except (OSError,ValueError): return False
    if name == 'google':
        if not u.existing_google_setup() or not u.approval_worker_current(): return False
        if not active('tarasec-agent-approvals.timer'): return False
        try:
            snapshot=json.loads(Path('/var/lib/tarasec/agent-status.json').read_text())
            return 0<=time.time()-snapshot.get('checked_at',0)<=180 and snapshot.get('approval_service') in ('connected','checking')
        except (OSError,ValueError): return False
    if name == 'operations': return u.operations_installed() and active('tarasec-operations-agent.timer')
    if name == 'ssh-window': return u.ssh_window_current()
    if name == 'ssh-auth': return u.ssh_auth_policy(policy['admin_user']).get('authenticationmethods') == 'publickey,password'
    if name == 'ssh-key':
        account = pwd.getpwnam(policy['admin_user'])
        path = Path(account.pw_dir)/'.ssh/authorized_keys'
        return path.is_file() and any(re.match(r'^(ssh-|ecdsa-)', line) for line in path.read_text().splitlines())
    if name == 'honeypot':
        if not active('tarasec-ssh-honeypot.service'): return False
        port=u.settings(Path('/etc/tarasecfw.conf')).get('SSH_HONEYPOT_PORT','22')
        return port.isdigit() and bool(run(['ss','-H','-ltn','sport = :'+port],capture_output=True).stdout.strip())
    return False


class Prerequisite(Exception): pass


def apply_component(name, u, policy, backup):
    # All adapters are noninteractive. A missing real prerequisite is an issue, not an input prompt.
    if name == 'tarakernel': raise Prerequisite('Experimental kernel adapter requires a deployment-tested procedure')
    if name == 'telemetry':
        run(['python3', u.REPO/'misc/install_telemetry_workers.py'])
        return {'collectors': 'installed_and_active'}
    if name == 'google' and (not Path('/etc/tarasec/agent-enrollment.json').is_file() or not u.existing_google_setup()):
        from enroll_google_manager import enroll
        from local_manager_policy import manager_hashes
        if not Path('/etc/tarasec/access.conf').is_file() or not manager_hashes(): raise Prerequisite('Google manager enrollment required on the approval website')
        enroll([], sync=True)
        run(['bash', u.REPO/'misc/install_agent_approvals.sh', '--no-enrollment'])
        answer=u.refresh_google(backup)
        if not answer.get('pending_configuration'):
            run(['systemctl','restart','tarasec-agent-approvals.timer'])
            run(['systemctl','start','tarasec-agent-approvals.service'])
        return answer
    if name == 'honeypot':
        cfg = u.settings(Path('/etc/tarasecfw.conf'))
        port = cfg.get('SSH_PORT', '')
        if not port.isdigit() or int(port) == 22:
            raise Prerequisite('Administrator SSH port must be assigned and verified before installing the honeypot')
        honeypot_port=cfg.get('SSH_HONEYPOT_PORT','22')
        if not honeypot_port.isdigit(): raise Prerequisite('Honeypot port is not assigned')
        if not active('tarasec-ssh-honeypot.service') and run(['ss','-H','-ltn','sport = :'+honeypot_port],capture_output=True).stdout.strip():
            raise Prerequisite('An existing workload owns the honeypot port; role-specific integration is required')
        run(['bash', u.REPO/'misc/setup_ssh_honeypot.sh', '--refresh-only'])
        return {'administrator_ssh': 'unchanged', 'honeypot': 'installed_or_refreshed'}
    if name == 'taralink' and not Path('/usr/local/sbin/taralink').exists():
        # The legacy combined installer also installs a kernel module. Never let
        # a ready taralink task silently deploy a requires_local_testing kernel.
        if not Path('/sys/module/tarakernel').is_dir():
            raise Prerequisite('A locally tested tarakernel must be installed before starting taralink')
        helper=shutil.which('mariadb_config') or shutil.which('mysql_config')
        if not helper: raise Prerequisite('MariaDB build headers are missing')
        import shlex
        flags=shlex.split(run([helper,'--cflags','--libs'],capture_output=True).stdout)
        backup.mkdir(parents=True,exist_ok=True)
        binary=backup/'taralink.new'
        run(['gcc','-g',u.REPO/'taralink/taralink.c','-o',binary,*flags,'-lcurl','-lcjson'])
        run(['install','-o','root','-g','root','-m','0755',binary,'/usr/local/sbin/taralink'])
        run(['install','-o','root','-g','root','-m','0644',u.REPO/'misc/systemd/taralink.service','/etc/systemd/system/taralink.service'])
        Path('/etc/tarasec/taralink-managed-by-systemd').touch()
        run(['systemctl','daemon-reload']);run(['systemctl','enable','--now','taralink.service'])
        return {'service':'installed','kernel':'existing tested module preserved'}
    if name == 'ssh-key': raise Prerequisite('Administrator public key must be enrolled; no private key is generated on the server')
    if name == 'ssh-auth':
        raise Prerequisite('First key-plus-password login and recovery verification required; existing verified policy is maintained without prompts')
    if name == 'ssh-window':
        cfg = u.settings(Path('/etc/tarasec-server-manager.conf'))
        if cfg.get('SSH_GOOGLE_REOPEN_ENABLED', '').lower() not in ('yes', 'true', '1'):
            raise Prerequisite('Google/TOTP reopening and recovery console must be verified once before closing SSH')
        run(['python3', '/usr/local/lib/tarasec/ssh_google_window.py', 'reconcile'])
        return {'existing_window_policy': 'reconciled'}
    if name == 'database' and not Path('/var/lib/mysql/taransvar').exists():
        raise Prerequisite('Initial local TaraSec database and credentials must be provisioned')
    if name == 'gatekeeper' and not Path('/var/www/html/dbfunc.php').exists():
        raise Prerequisite('Initial Gatekeeper database connection must be provisioned')
    answer=u.apply_feature(name,backup)
    if name=='taralink': run(['systemctl','enable','--now','taralink.service'])
    if name=='google' and not (isinstance(answer,dict) and answer.get('pending_configuration')):
        run(['systemctl','restart','tarasec-agent-approvals.timer'])
        run(['systemctl','start','tarasec-agent-approvals.service'])
    return answer


def converge(policy, revision, generation, repo, cohort='fleet'):
    import standard_upgrade as u
    u.REPO = repo
    state = u.load_state()
    previous_result = state.get('managed_upgrade', {})
    if state.get('roles') != policy['roles']: raise ValueError('Assigned roles changed; explicit reassignment required')
    release = json.loads((repo/'release.json').read_text())
    selected, excluded = feature_plan(policy, release, cohort)
    result = dict(status='running', revision=revision, generation=generation, checked_at=time.time(),
                  withheld_tasks=[], pending=[], failed=[], cohort=cohort)
    if (previous_result.get('revision'), previous_result.get('generation')) == (revision, generation) and previous_result.get('last_failure'):
        result['last_failure'] = previous_result['last_failure']
    backup = STATE.parent/'backups'/('daily-'+str(int(time.time())))
    # Existing upgrade and daily workers share the same mutation lock.
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        wait_for_lock(lock)
        state = u.load_state()
        state['managed_upgrade'] = result
        record(result)
        for task in excluded:
            name=task['component']
            try:
                current=healthy(name,u,policy)
                old=state.get('features',{}).get(name,{})
                effective_only=name in ('database','ssh-key','ssh-auth','ssh-window')
                if current and (effective_only or component_unchanged(policy,old,revision,name,fingerprint(repo,name))):
                    continue
            except (OSError,ValueError,KeyError,subprocess.SubprocessError): pass
            result['withheld_tasks'].append(task)
        for name in selected:
            old = state.setdefault('features', {}).get(name, {})
            content = fingerprint(repo, name)
            try:
                working = healthy(name, u, policy)
                effective_only = name in ('database', 'ssh-key', 'ssh-auth', 'ssh-window')
                if working and (effective_only or component_unchanged(policy,old,revision,name,content)):
                    state['features'][name]=dict(old,status='completed',managed_fingerprint=content,installed_version=release['version'],installed_revision=revision)
                    u.save(state)
                    continue
                answer = apply_component(name, u, policy, backup/name)
                if isinstance(answer, dict) and (answer.get('pending_configuration') or answer.get('activation') in ('pending_model_configuration', 'pending_model_connection')):
                    raise Prerequisite('Component configuration or web activation pending')
                if not healthy(name, u, policy): raise ValueError('Post-upgrade health check failed')
                state['features'][name] = dict(old, status='completed', managed_fingerprint=content,
                    installed_version=release['version'], installed_revision=revision, details=answer or {})
                u.save(state)
            except Prerequisite as error:
                result['pending'].append({'component':name, 'reason':str(error)})
                result['withheld_tasks'].append({'component':name,'state':'requires_local_testing' if name in ('tarakernel','ssh-auth','ssh-window') else 'requires_manual_installation'})
                # Stop dependents after a missing core dependency; never run against a guessed schema.
                if name in ('database', 'runtime', 'google'): break
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                result['failed'].append({'component':name,
                    'reason':str(getattr(error,'safe_reason',type(error).__name__))[:160]})
                break
        result.update(status='failed' if result['failed'] else 'pending' if result['pending'] else 'verified', checked_at=time.time())
        if result['status'] == 'verified':
            # Recheck the whole eligible set after all installers have finished.
            for name in selected:
                if not healthy(name,u,policy): result['failed'].append({'component':name,'reason':'Final health check failed'})
            if result['failed']: result['status']='failed'
        if result['status'] == 'verified':
            result['health']={'ok':True,'checked_at':time.time()}
            prior = previous_result
            result['verified_at'] = prior.get('verified_at', time.time()) if prior.get('revision') == revision else time.time()
        if result['failed']: note_failure(result)
        record(result)
        if result['status']=='verified' and 'runtime' in selected and INSTALL.exists():
            for source in (repo/'misc').glob('*.py'):
                shutil.copyfile(source,INSTALL/source.name);(INSTALL/source.name).chmod(0o644)
            health_source=INSTALL/'health-source'/'misc'
            health_source.mkdir(parents=True,exist_ok=True)
            for source in (repo/'misc').glob('*.py'): shutil.copyfile(source,health_source/source.name)
            for relative in ('worker_read_dmesg.pl', 'worker_conntrack.pl',
                             'systemd/worker_read_dmesg.service', 'systemd/worker_conntrack.service'):
                source=repo/'misc'/relative
                destination=health_source/relative
                destination.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(source,destination)
            shutil.copyfile(repo/'misc/install.sql',health_source/'install.sql')
            atomic(INSTALL/'health-target.json',dict(revision=revision,generation=generation,features=selected))
    return result


def check_health(policy):
    import standard_upgrade as u
    STATE.parent.mkdir(parents=True,exist_ok=True)
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return 0
        state=json.loads(STATE.read_text()) if STATE.exists() else {}
        result=state.get('managed_upgrade',{})
        # A health failure keeps being rechecked and may recover. A failed installation may not:
        # only a new upgrade run can show that the release was installed.
        failures=result.get('failed') or []
        rechecking=result.get('status')=='failed' and bool(failures) and all(f.get('reason')==HEALTH_FAILED for f in failures)
        if result.get('status')!='verified' and not rechecking: return 0
        try:
            target=private_json(INSTALL/'health-target.json')
            if (target.get('revision'),target.get('generation'))!=(result.get('revision'),result.get('generation')):
                raise ValueError('Health target mismatch')
            u.REPO=INSTALL/'health-source'
            failed=[name for name in target['features'] if not healthy(name,u,policy)]
        except (OSError,ValueError,KeyError,subprocess.SubprocessError): failed=['health_evidence']
        result['health']={'ok':not failed,'checked_at':time.time()}
        if failed:
            result['status']='failed'
            result['failed']=[{'component':name,'reason':HEALTH_FAILED} for name in failed]
            if not rechecking: note_failure(result)
        elif rechecking:
            result.update(status='verified',failed=[],verified_at=time.time())
            # An older controller latched the failure without last_failure.
            result.setdefault('last_failure',{'at':result.get('checked_at',time.time()),'failed':failures[:5]})
            result['last_failure']['recovered_at']=time.time()
        record(result)
        return 1 if failed else 0


class DailyBlocked(ValueError):
    def __init__(self, stage, error):
        code = getattr(error, 'returncode', None)
        suffix = '; exit ' + str(code) if type(code) is int else ''
        super().__init__(stage + ' failed (' + type(error).__name__ + suffix + ')')


def collab_freeze(policy):
    """True while an AI collaboration freeze is open (docs/CLAUDE_COLLABORATION.md).

    Kept self-contained: this file runs from its installed copy, which must not
    depend on a module that only a later upgrade would install. An unreachable
    GitHub counts as frozen, because waiting is the safe direction. The node
    owner can turn the check off with "collab_freeze_check": false.
    """
    if policy.get('collab_freeze_check', True) is False:
        return False
    request = urllib.request.Request(
        'https://api.github.com/repos/oyst12rsas/taransvar/issues?state=open&labels=freeze&per_page=100',
        headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'tarasec-managed-upgrade'})
    with urllib.request.urlopen(request, timeout=15) as response:
        issues = json.load(response)
    if not isinstance(issues, list):
        raise ValueError('Unexpected freeze response')
    return any(isinstance(i, dict) and i.get('state') == 'open' and 'pull_request' not in i
               and i.get('author_association') in ('OWNER', 'MEMBER', 'COLLABORATOR')
               for i in issues)


def collab_frozen(policy):
    try:
        return collab_freeze(policy)
    except Exception:  # Any failure to read the freeze state means wait.
        return True


def daily_step(stage, action, *args, **kwargs):
    try: return action(*args, **kwargs)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # Fixed stage labels and exception classes only, never argv or provider output.
        raise DailyBlocked(stage, error) from None


def manual_promotion_wait(decision, offered):
    """Return true only when the gate is clear except for automatic promotion."""
    reason = decision.get('reason')
    if decision.get('allowed') is not True:
        return reason == 'Waiting for healthy test machines and observation period'
    # Fleet nodes are normally allowed to keep running the last stable revision
    # while the newest main revision waits for canary health and soak. A manual
    # owner request explicitly chooses that offered revision instead.
    return reason == 'Eligible pinned release' and decision.get('target_revision') != offered


def daily(policy, *, manual=False):
    if Path('/etc/tarasec-operations-feed/tokens.json').is_file():
        daily_step('Central local identity refresh',refresh_rollout_local_addresses)
    before = json.loads(STATE.read_text()).get('managed_upgrade', {}) if STATE.exists() else {}
    origin=daily_step('Source repository lookup',git,policy,'remote','get-url','origin',capture_output=True).stdout.strip()
    if origin not in ('https://github.com/oyst12rsas/taransvar.git','https://github.com/oyst12rsas/taransvar','git@github.com:oyst12rsas/taransvar.git'):
        raise ValueError('Assigned source repository changed')
    daily_step('Source fetch',git,policy, 'fetch', '--no-tags', 'https://github.com/oyst12rsas/taransvar.git', 'main:refs/remotes/origin/main', capture_output=True)
    offered = daily_step('Release revision lookup',git,policy, 'rev-parse', 'refs/remotes/origin/main', capture_output=True).stdout.strip()
    if not SHA.fullmatch(offered): raise ValueError('Invalid source revision')
    manifest = json.loads(daily_step('Release manifest lookup',git,policy, 'show', offered+':release.json', capture_output=True).stdout)
    decision = daily_step('Central rollout evidence',gate,policy, offered, manifest['version'])
    manual_override = manual and manual_promotion_wait(decision, offered)
    if manual_override:
        # An explicit owner-run upgrade selects current main instead of the
        # automatic fleet's older stable pin. Pause, failed-candidate hold,
        # test enrollment and local task prerequisites remain authoritative.
        decision = dict(decision, allowed=True, target_revision=offered, cohort='manual',
                        reason='Owner-requested manual upgrade')
        print('Manual upgrade requested: overriding the automatic test-cohort promotion delay.')
    target = decision.get('target_revision')
    generation = decision.get('generation', 0)
    if decision.get('allowed') is not True or not isinstance(target, str) or not SHA.fullmatch(target):
        reason=str(decision.get('reason','rollout not ready'))
        if isinstance(decision.get('detail'),str) and decision['detail']:
            reason=(reason+': '+decision['detail'])[:300]  # central explains why (counts only, no other units)
        scheduler_notice('waiting',reason)
        print('Daily upgrade waiting: '+reason)
        return 0
    # Test units retry a failed candidate every night; fleet units wait for a new decision.
    if (decision.get('cohort') != 'canary' and before.get('revision') == target
            and before.get('generation') == generation and before.get('status') == 'failed'):
        print('Daily upgrade held after failure; use central rollout reset before retrying.')
        return 0
    # Test units run in the nightly window no matter what: no activity, session or freeze blockers.
    # Fleet units keep them; they only get releases that test units have already run.
    test_unit = decision.get('cohort') == 'canary'
    manual_run = decision.get('cohort') == 'manual'
    unblocked = manual or test_unit
    if not unblocked and not daily_step('Local activity evidence',quiet,policy):
        busy_notice('Waiting for quiet activity and inactive sessions')
        return 0
    if not test_unit and collab_frozen(policy):
        scheduler_notice('waiting','AI collaboration freeze open or freeze status unavailable')
        print('Daily upgrade waiting: AI collaboration freeze open or freeze status unavailable.')
        return 0
    with tempfile.TemporaryDirectory(prefix='tarasec-release-') as tmp:
        repo = Path(tmp)
        daily_step('Release archive',export_release,policy, target, repo)
        # Recheck pause/generation and activity after download/export, immediately before dispatch.
        latest=daily_step('Central rollout recheck',gate,policy,offered,manifest['version'])
        manual_recheck = (manual_run and latest.get('generation') == generation and
                          ((latest.get('allowed') is True and latest.get('target_revision') == target) or
                           manual_promotion_wait(latest, offered)))
        if ((not manual_recheck and (latest.get('allowed') is not True or
                latest.get('target_revision')!=target or latest.get('generation')!=generation or
                latest.get('cohort')!=decision.get('cohort'))) or
                (not test_unit and collab_frozen(policy))):
            scheduler_notice('waiting','Rollout or freeze changed before dispatch')
            return 0
        if not unblocked and not daily_step('Local activity recheck',quiet,policy):
            busy_notice('Activity started before dispatch')
            return 0
        # Execute only a controller from a revision which has passed this unit's central gate.
        try:
            result = run(['python3', repo/'misc/managed_upgrade.py', 'apply', '--revision', target,
                      '--generation', str(generation), '--cohort', decision.get('cohort','fleet')], stdin=subprocess.DEVNULL,
                         timeout=1800, capture_output=True)
        except (OSError, subprocess.SubprocessError) as error:
            def diagnostic(value):
                if isinstance(value,bytes):value=value.decode('utf-8','replace')
                return str(value or '')[-32768:]
            atomic(STATE.parent/'last-daily-error.json',dict(error=type(error).__name__,
                stdout=diagnostic(getattr(error,'stdout','')),stderr=diagnostic(getattr(error,'stderr',''))))
            current=json.loads(STATE.read_text()).get('managed_upgrade',{}) if STATE.exists() else {}
            if current.get('revision')!=target or current.get('generation')!=generation or current.get('status')!='failed':
                failure=dict(status='failed', revision=target, generation=generation, checked_at=time.time(), failed=[{'component':'release','reason':'Execution failed or timed out'}])
                note_failure(failure)
                record(failure)
            raise DailyBlocked('Pinned release execution',error) from None
        print(result.stdout)
        exit_code = result.returncode if type(getattr(result, 'returncode', 0)) is int else 0
        if exit_code:
            def diagnostic(value):
                if isinstance(value,bytes):value=value.decode('utf-8','replace')
                return str(value or '')[-32768:]
            atomic(STATE.parent/'last-daily-error.json',dict(error='component rollout failed',
                exit_code=exit_code, stdout=diagnostic(result.stdout),
                stderr=diagnostic(result.stderr)))
            print('Upgrade details saved locally in /var/lib/tarasec/upgrade/last-daily-error.json.')
            return exit_code
        if result.stderr: print('See component service journals for additional diagnostics.')
    return 0



def rollout_local_addresses():
    """Observe this host's assigned IPv4 addresses; no DB address or VPN assumption."""
    rows=json.loads(run(['ip','-j','-4','address','show'],capture_output=True).stdout)
    addresses=set()
    for row in rows:
        for entry in row.get('addr_info',[]):
            if entry.get('family')!='inet': continue
            address=ipaddress.IPv4Address(entry.get('local',''))
            if not address.is_loopback and not address.is_unspecified and not address.is_multicast:
                addresses.add(str(address))
    if not addresses: raise ValueError('No assigned local IPv4 address for central rollout identity')
    return sorted(addresses)


def refresh_rollout_local_addresses():
    import grp
    directory=Path('/etc/tarasec-operations-feed')
    if directory.is_symlink(): raise ValueError('Symlinked rollout identity directory')
    addresses=rollout_local_addresses()
    directory.mkdir(parents=True,exist_ok=True,mode=0o750)
    os.chown(directory,0,grp.getgrnam('www-data').gr_gid)
    os.chmod(directory,0o750)
    atomic(directory/'rollout-local-addresses.json',dict(addresses=addresses),0o644)


def prepare_rollout_web(source):
    import standard_upgrade as u
    if u.operations_central_database() is not True: return
    refresh_rollout_local_addresses()
    import grp
    directory=Path('/var/lib/tarasec-rollout')
    if directory.is_symlink(): raise ValueError('Symlinked rollout storage is not permitted')
    directory.mkdir(parents=True,exist_ok=True,mode=0o770)
    os.chown(directory,0,grp.getgrnam('www-data').gr_gid);os.chmod(directory,0o770)
    if not (directory/'policy.json').exists():
        atomic(directory/'policy.json',dict(paused=True,canaries=[],generation=1,soak_seconds=82800),0o660)
        os.chown(directory/'policy.json',0,grp.getgrnam('www-data').gr_gid)
    web=Path('/var/www/html')
    if not (web/'dbfunc.php').is_file(): raise ValueError('Central Gatekeeper web root is not configured')
    backup=STATE.parent/'backups'/('daily-bootstrap-'+str(int(time.time())))
    for relative in ('script/modelProviderError.php','script/aiGatewayAssess.php','script/operationsActivity.php','script/operationsActivityAuth.php','script/upgradeRolloutLib.php','script/upgradeNotices.php','gatekeeper/func/upgradeRollout.php'):
        src=source/'html'/relative;dst=web/relative
        run(['php','-l',src],capture_output=True)
        u.backup(dst,backup)
        shutil.copyfile(src,dst);dst.chmod(0o644)
    index=web/'gatekeeper/index.php'
    text=index.read_text()
    needle='<a href="index.php?f=setup">Setup</a>'
    if 'f=upgradeRollout' not in text and needle in text:
        u.backup(index,backup)
        u.atomic(index,text.replace(needle,needle+' · <a href="index.php?f=upgradeRollout">Upgrade rollout</a>'),0o644)
    print('Central rollout control ready: /gatekeeper/index.php?f=upgradeRollout (administrator login required).')


def enroll(source, roles, admin_user, reassign=False):
    STATE.parent.mkdir(parents=True,exist_ok=True)
    with (STATE.parent/'upgrade.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return enroll_locked(source,roles,admin_user,reassign)


def enroll_locked(source, roles, admin_user, reassign=False):
    if not roles: raise ValueError('Assign roles once before enabling daily upgrades')
    old = private_json(POLICY) if POLICY.exists() else None
    if old and old['roles'] != roles and not reassign: raise ValueError('Role assignment is fixed; use explicit reassignment')
    import standard_upgrade as u
    state=u.load_state()
    if state.get('roles') and state['roles']!=roles and not reassign:
        raise ValueError('Role reassignment must be explicit')
    pwd.getpwnam(admin_user)
    source = source.resolve()
    policy = dict(enabled=True, roles=roles, admin_user=admin_user, source_repo=str(source),
                  excluded_features=(old.get('excluded_features', []) if old else
                      sorted(name for name, record in state.get('features', {}).items()
                             if record.get('choice') == 'never')), quiet_seconds=300)
    url = git(policy, 'remote', 'get-url', 'origin', capture_output=True).stdout.strip()
    if url not in ('https://github.com/oyst12rsas/taransvar.git', 'https://github.com/oyst12rsas/taransvar', 'git@github.com:oyst12rsas/taransvar.git'):
        raise ValueError('Daily source must be the assigned TaraSec repository')
    prepare_rollout_web(source)
    atomic(POLICY, policy)
    state['roles']=roles
    state['managed_policy']={'enabled':True,'schedule':'03:00–03:10 Europe/Oslo','roles':roles}
    u.save(state)
    INSTALL.mkdir(parents=True, exist_ok=True)
    for path in (source/'misc').glob('*.py'):
        shutil.copyfile(path, INSTALL/path.name); (INSTALL/path.name).chmod(0o644)
    # Stop the older notice-driven path from bypassing the staged daily controller.
    adapter = Path('/usr/local/lib/tarasec-operations/operations_upgrade.py')
    if adapter.parent.is_dir(): shutil.copyfile(source/'misc/operations_upgrade.py', adapter)
    service='''[Unit]\nDescription=TaraSec staged daily desired-state upgrade\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 /usr/local/lib/tarasec-upgrade/managed_upgrade.py daily\nTimeoutStartSec=35min\n'''
    timer='''[Unit]\nDescription=Daily TaraSec release rollout at 03:00 Europe/Oslo\n[Timer]\nOnCalendar=*-*-* 03:00:00 Europe/Oslo\nRandomizedDelaySec=10min\nPersistent=true\n[Install]\nWantedBy=timers.target\n'''
    Path('/etc/systemd/system/tarasec-managed-upgrade.service').write_text(service)
    Path('/etc/systemd/system/tarasec-managed-upgrade.timer').write_text(timer)
    Path('/etc/systemd/system/tarasec-managed-health.service').write_text('[Unit]\nDescription=Verify the deployed TaraSec release\n[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/python3 /usr/local/lib/tarasec-upgrade/managed_upgrade.py check\nTimeoutStartSec=60\n')
    Path('/etc/systemd/system/tarasec-managed-health.timer').write_text('[Unit]\nDescription=Observe staged TaraSec release health every minute\n[Timer]\nOnBootSec=2min\nOnUnitInactiveSec=60s\n[Install]\nWantedBy=timers.target\n')
    run(['systemctl', 'daemon-reload']); run(['systemctl','enable','--now','tarasec-managed-upgrade.timer','tarasec-managed-health.timer'])
    print('Daily maintenance enabled: 03:00–03:10 Europe/Oslo. Roles retained. Central rollout policy selects test units and holds fleet promotion.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('daily','manual','apply','check'))
    parser.add_argument('--revision'); parser.add_argument('--generation', type=int, default=0)
    parser.add_argument('--cohort',choices=('canary','fleet','manual'),default='fleet')
    args=parser.parse_args(argv)
    if os.geteuid()!=0: raise ValueError('Run as root')
    policy=private_json(POLICY)
    if policy.get('enabled') is not True: return 0
    if args.command=='check':
        answer=check_health(policy)
        retry_when_due()
        return answer
    if args.command=='apply':
        if not args.revision or not SHA.fullmatch(args.revision): raise ValueError('Invalid pinned revision')
        try: answer=converge(policy,args.revision,args.generation,Path(__file__).resolve().parent.parent,args.cohort)
        except Busy as error:
            # Exit 0: an older controller records any other exit as a failed release.
            busy_notice(str(error))
            return 0
        print(json.dumps(answer)); return 1 if answer['status']=='failed' else 0
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with (STATE.parent/'daily.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try: return daily(policy, manual=args.command == 'manual')
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            # No credential-bearing command output is published.
            reason=str(error) if isinstance(error,DailyBlocked) else type(error).__name__+'; local setup or central evidence unavailable'
            scheduler_notice('blocked',reason)
            print('Daily maintenance blocked: '+reason)
            return 1

if __name__=='__main__': raise SystemExit(main())

