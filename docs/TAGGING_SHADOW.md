# Shadow-mode tagging assessment

First implementation step of the tagging assessment policy (private design repo
`tarasec_AI`, `docs/TAGGING_ASSESSMENT_POLICY.md`). **Shadow mode:** it records
evidence and the severity the policy *would* give each source, next to the tag the
gateway applies today. It never changes a tag, the kernel module or any other table.

## What it does

Every 5 minutes on a gateway (`tarasec-tagging-shadow.timer`):

1. Reads SSH connections (port 22 by default) from the local `traffic` table, merging
   rows of the same connection.
2. Classifies each connection as **short** (few packets, a few seconds: typical of a
   rejected login or a scanner) or **long** (minutes, many packets: typical of an
   accepted session). Once `traffic.observedBytes` exists, byte limits can be set too.
3. Records evidence in `taggingEvidence`:

| Evidence | Pattern | Default weight |
|---|---|---|
| `ssh_bruteforce_flows` | ≥ 10 short connections from one source to one target in 15 min | 40 |
| `scan_activity` | short connections from one source to ≥ 5 targets in 15 min | 30 |
| `ssh_possible_breach` | a long session right after such a burst, same source and target | 55 |
| `ssh_regular_retry` | short connections at regular intervals from a LAN device to one target (the innocent "old saved password / background job" case) | 10 |

4. Reads this node's own `sshd` log lines from the journal (failed password,
   invalid user, accepted login) and records login evidence (policy sections 6.2, 6.3
   and 6.5):

| Evidence | Pattern | Default weight |
|---|---|---|
| `login_failure` | 1–4 failed logins from one source in 15 min (logged only) / ≥ 5 (soft tag) / ≥ 10 (hard tag) | 5 / 30 / 70 |
| `multi_username_attempt` | failed logins with > 3 different usernames from one source (credential stuffing) | 70 |
| `login_success_after_failures` | a successful login after ≥ 5 failures: possible breach, never a clear | 40 |
| `login_regular_retry` | a LAN device failing with one username at regular intervals (old saved password) | 10 |

   A few failures followed by a successful login with the same username (a typo)
   give no evidence. Public-key failures are ignored, because clients routinely offer
   several keys. Set `"login": { "sshd_journal": false }` to skip this part.

5. Scores each source in `taggingShadowScore`: weights decay with their half-life,
   are summed, capped at 100 and mapped to severity 0–6. Traffic patterns alone stop at
   severity 4, because SSH automation with keys also makes many short connections, and
   traffic-pattern evidence from LAN sources counts at half weight. Login evidence is
   direct, so it can reach severity 5–6.

The rules are plain code (`misc/tagging_shadow.pm`), not AI, so they are testable and
explainable. The AI's later role is to write explanations and correlate, not to set
weights or severities.

## Install and use

The normal upgrade installs and starts it on every node (`tarasec upgrade`: the
database step creates the tables, and the runtime step runs
`misc/install_tagging_shadow.sh`). A failure there is reported but does not stop the
upgrade. To install by hand:

```bash
sudo perl misc/upgrade_db.pl          # creates taggingEvidence and taggingShadowScore
sudo bash misc/install_tagging_shadow.sh
sudo perl /root/taransvar/perl/tagging_shadow.pl --report
```

To switch it off on one node, put `{ "enabled": false }` in
`/etc/tarasec/tagging_policy.json`. The timer keeps running, but each run exits at once.

The report lists sources with active evidence, the severity they would get, their
current tag, and `<- differs from current tag` where they differ. Those differences are
what the shadow phase is for: each one is either a missed attack or a rule to tune.

`--dry-run` prints the evidence without writing. Local overrides go in
`/etc/tarasec/tagging_policy.json` (same keys as `misc/tagging_policy.json`), for
example an allowlist of known automation:

```json
{ "ssh_traffic": { "allowlist": [{ "source": "192.168.1.20", "target": "192.168.1.5" }] } }
```

## Limits

- Indirect signal: a short connection is probably, not certainly, a failed login.
- Port 22 only unless `ssh_ports` is changed.
- Subjects are source IPs. NAT and CGNAT can put several users behind one address.
- Demo traffic is not yet separated (`isDemo` exists but is not set).
- Login evidence covers only this node's own `sshd`. Logins on devices behind the
  gateway are seen only as traffic patterns, and reports from other nodes
  (`hackReport`, `ssh_fail`) are not used as evidence yet.
- Login evidence attaches to the source IP only, not yet to the `Account` subject.

## Tests

- `perl tests/tagging_shadow_test.pl`: the rules against the policy's acceptance tests
  (1–3, 6, 12, 16–20), the sshd line parser and severity bands, with no database.
- `tests/tagging_shadow_db_test.pl`: the job against a real MySQL or MariaDB with
  synthetic traffic and sshd lines (`TARASEC_TEST_DSN`, `TARASEC_TEST_USER`, `TARASEC_TEST_PASS`).
