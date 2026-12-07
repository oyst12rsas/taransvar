# Operations command approvals (design)

Status: **partly implemented.** Stages 1–3 (section 10): DB tables (migration 101), base rule pack, root-only record, rule matching, the five choices, step-in ladder, expiry, tamper tripwire, and the Gatekeeper page (`index.php?f=commands`). AI-routed asks are answered by the paid tier after `ai_delay_seconds` (Run or No only; verdict and provenance in the root record first). Signed SOC rule packs (section 9) are loaded from `/etc/tarasec/operations-rules/soc/`. **Not yet:** distributing packs over TSEC1, and the verified app channel (both need #379). Applies to every TaraSec node.
Related: #377 (protocol proposal), #379 (TSEC1 message spec), #378 (`escalate` action).

Recommended by AI; not yet reviewed or authorized by the TaraSec team.

## 1. Goal

The local model (Ollama via Flowise) proposes specific commands to run. Each command is judged against a local command list. The node owner decides, per command, whether it runs, is asked about, or is never run. Who gets asked is set by local configuration, not by the person answering.

Nothing here widens what the worker may do. The existing guards still apply before any command runs: mode, quiet time, absolute-path argv, the separate reboot action, and reason / expected result / recovery plan.

## 2. Choices and flags

When a command needs a decision, the approver chooses one of five options:

| Choice | Now | Next time the model proposes it |
|---|---|---|
| **No** | not run | asked again |
| **Run** | runs once | asked again |
| **Always ask** | runs once | asked again, of whoever the local configuration names |
| **Always run** | runs once | runs without asking (rule flag `always_run`) |
| **Never** | not run | never run and never asked about (rule flag `never`) |

So a rule in the command list carries one of three flags: `always_run`, `always_ask` or `never`. Strictness order: `never` > `always_ask` > `always_run`.

**A command the model proposes that matches no rule** is added as an exact learned rule. In Demo mode, an unmodified learned rule follows the owner's Demo authorization and runs through the normal validation and quiet-time checks; in other modes it is asked about. An owner can make a learned rule explicitly `always_ask` or `never`.

**A command that matches a `never` rule** is not asked about. The worker tells the model, as a fixed correction, that the owner blocked that command, so the model picks another step. The event is recorded.

## 3. Who is asked

Local configuration decides who answers an `always_ask` command. It lives in the root-only authority file `/etc/tarasec/operations-commands.json` (root, 0600):

```json
{
  "ask": {
    "default_approver": "soc",
    "overrides": [
      {"match": ["/usr/bin/systemctl", "restart", "{unit}"], "params": {"unit": "^tarasec-[a-z0-9-]+\\.service$"}, "approver": "ai"},
      {"match": ["/usr/sbin/nft", "{*}"], "approver": "operator"}
    ],
    "ai_delay_seconds": 600,
    "expires_seconds": 3600
  },
  "roles": {
    "soc":      {"identities": ["soc:<kid>"],      "channels": ["app"]},
    "operator": {"identities": ["operator:<kid>"], "channels": ["app", "gatekeeper"]}
  },
  "channels": {
    "app":        {"trust": "verified"},
    "gatekeeper": {"trust": "unverified", "choices": ["no", "never", "run", "always_ask"]},
    "ops_agent":  {"trust": "unverified", "choices": ["no", "never", "run", "always_ask"]}
  }
}
```

- **Approver roles:** `ai` (the paid model, see #378), `soc` and `operator`.
- **Step-in ladder:** an operator may answer any ask, SOC may answer SOC and AI asks, and the AI answers only AI asks.
- **AI delay:** an AI ask goes to the AI only after `ai_delay_seconds`, and only if no person has answered by then. If no paid tier is configured or its budget is spent, the ask stays open for people.
- **AI choices:** the AI may answer only **Run** or **No**; it never changes rules. The worker calls the paid tier itself, stores the verdict and its provenance (#372) in the root record, and only then writes the decision to the DB with `decidedVia='ai'`, and only while no person has answered. A DB decision via `ai` that doesn't match the recorded verdict is rejected. Only the ask itself (argv, issue, reason, expected result, recovery plan) is sent.
- **Expiry:** an ask nobody qualified answers within `expires_seconds` expires, is reported as `ask_expired`, and the command does not run.
- **Overrides:** they use the same argv-template matching as the command list (section 4). If several match, the most specific wins.
- **Operators:** the operator source may also be the existing local managers in `/etc/tarasec/access.conf`.

## 4. Command list (DB)

The command list is large, so it lives in the local DB, added through a reviewed migration. The worker reaches it through a Perl bridge, like `operations_manual_issues.pl`.

```
operationsCommand
  commandId, argvTemplate (JSON array), params (JSON: name → regex), flag ENUM('always_run','always_ask','never'),
  firstSeen, lastProposed, lastRun, timesProposed, timesRun, flagChangedBy, flagChangedVia, flagChangedAt

operationsCommandAsk
  askId (UUID), commandId, argv (JSON), argvSha256, issueKey, approverRole, reason, expectedResult,
  recoveryPlan, createdAt, deadline, decision ENUM('pending','no','run','always_ask','always_run','never','expired'),
  decidedBy, decidedVia, decidedAt, exitCode
```

**Matching:**
- A template element is either literal text or a placeholder `{name}`.
- A placeholder value must fully match its regex in `params`.
- `{*}` matches the rest of argv and is allowed only in `never` rules and approver overrides.
- An exact template (no placeholders) is just the special case with no slots.
- When several rules match, the most specific wins: more literal elements first, then narrower regexes. Ties go to the stricter flag.

**`argvSha256`** is SHA-256 over each argv element encoded as UTF-8 and followed by `0x00`, the same as in #379.

## 5. Trust: what the worker believes

The local DB is writable by the web application, so the DB alone must never make a command run without asking.

**Root-only record** (`/var/lib/tarasec-operations/command-record.json`, root, 0600) holds two things:

1. **Pending asks:** the full argv, argv hash, approver role, deadline and the matched rule. Each is written **before** it goes to the DB or any channel, and deleted once the ask is decided, run or expired. The DB keeps the history.
2. **`always_run` rules:** the worker's own copy of every rule currently flagged `always_run` (template, params, flag), written when a verified operator chose **Always run**. It is removed when the rule becomes stricter again.

**What the worker trusts:**
- A command runs without asking only if the matching DB rule says `always_run` **and** the root record holds the same rule.
- A decision counts only if it matches a pending ask in the root record (argv hash, deadline, undecided), comes from an identity holding a sufficient role, arrives through a channel that role may use, and is a choice that channel allows.
- **Tightening** (anything that makes a rule stricter) is accepted from the DB directly, because it can only reduce what runs.
- **Always run** is the only relaxation. It is accepted only from an operator, through a channel with `trust: verified`.

## 6. Tamper tripwire (honeypot)

Each tick, the worker compares the DB with its root record. Any of these fires the tripwire:

- a DB rule says `always_run` but the root record has no matching rule
- the template or params of an `always_run` rule differ from the record
- a pending ask's argv, argv hash or approver role differs from the record
- a rule held in the record has been deleted from the DB

**When it fires:**
- **Stay silent toward the DB.** The tampered row is not reverted or marked, and Gatekeeper keeps showing it as changed.
- **Never act on it.** Decisions keep using the root record, so a planted `always_run` is still asked about under its real flag.
- **Raise a security issue** to SOC and the operator through their configured channels, and to central threat reporting. It says what changed, from what to what, and when.
- **Collect evidence:** the time window, Gatekeeper and web access logs, DB sessions if logged, and active SSH sessions. If the planted command is later proposed, that is recorded too.
- **Only an operator ends the honeypot:** either restore the row from the record, or keep watching.

**Consequence:** editing rule flags directly in the DB, outside Gatekeeper's path for stricter changes and the verified operator choice, also fires the tripwire. That is intended.

## 7. Channels

| Channel | Trust | Why |
|---|---|---|
| App, through TSEC1 (#379) | verified | The node signs the ask; the app checks the signature, shows the command from the signed content, and signs the decision. A compromised broker or backend cannot change what is shown. |
| Gatekeeper (local web) | unverified | The browser trusts whatever the server renders, so a compromised web app could show one command while the approval covers another. |
| tarasec.org approval page | unverified | Same reason. |

Unverified channels may offer only the choices listed for them in the authority file. By default that is No, Never, Run and Always ask. **Always run** is excluded, because it permanently removes the question. A compromised node (root) is out of scope: it does not need approvals.

## 8. Flow

1. The model returns `action: command` with argv, reason, expected result and recovery plan. The existing validator and hard limits run first.
2. The worker matches the command against the DB rules, cross-checked with the root record:
   - **`never`:** feedback to the model, record the event, stop.
   - **`always_run`** (and present in the root record): the normal mode and quiet-time gates, run, verify.
   - In **Demo**, an unclassified command or an untouched learned rule uses the owner's mode authorization and the normal validation and quiet-time gates. Explicit owner `always_ask` and `never` choices still apply. The worker records the authorization and result.
   - In **Production**, an unclassified command is added as an exact learned `always_ask` rule. An explicit **`always_ask`** in any mode writes a pending ask to the root record, then to the DB, then posts it to the configured approver role's identities on their channels. An AI ask waits `ai_delay_seconds`. The issue shows `awaiting_approval`, and other issues keep being checked meanwhile.
3. A decision arrives and is verified (section 5):
   - **No:** not run.
   - **Never:** not run, and the rule becomes `never`.
   - **Run** or **Always ask:** run once through the normal gates.
   - **Always run:** run once, and record the rule as `always_run` in the root record first, then in the DB.
   The worker sends `cancel` to the other identities that were asked, deletes the pending entry from the root record, and records the result in the DB.
4. On expiry: report `ask_expired`, delete the pending entry, and the command does not run.

## 9. Rule packs: SOCs fork and adapt

In practice, each SOC will fork the rules and adapt them for the servers it looks after. So rules and approver settings are **data in versioned rule packs**, not code. Three layers apply, lowest first:

| Layer | Who maintains it | Where it lives |
|---|---|---|
| Base pack | TaraSec, in this repository | `misc/operations-rules/base.json`, shipped by releases |
| SOC pack | Each SOC, in its own fork or repository | Distributed to that SOC's servers (over TSEC1 once #379 exists; until then by the managed upgrade) |
| Local overrides | The server owner | Root-only authority file and the local DB |

**Pack format** (JSON, same rule shape as section 4):

```json
{"pack": "soc-example", "version": 12, "extends": "tarasec-base@3",
 "rules": [{"argv": [...], "params": {...}, "flag": "always_ask", "approver": "soc"}],
 "approvers": {"default_approver": "soc"},
 "sig": "<Ed25519 by the SOC key>"}
```

**Merge rules:**
- **Precedence:** a higher layer replaces a lower layer's rule with the same template.
- **Tightening always wins**, from any layer. A `never` from any layer cannot be relaxed by a higher one unless the owner removes it locally.
- **Who may relax:** a SOC pack may set `always_run` only if the owner has delegated that to that SOC in the authority file (`"soc_packs": {"soc-example": {"key": "<pinned public key>", "may_set_always_run": false}}`, default `false`). Without that delegation, a SOC `always_run` rule is treated as `always_ask`.
- **Signatures:** a SOC pack is accepted only if it is signed by the SOC key pinned in the owner's authority file. The base pack is verified as part of the release.
- **Trust rules apply to the merged result.** The rules from section 5 work on the merged rule set: an `always_run` from a delegated, signed SOC pack is written into the root record when the pack is accepted, and the tripwire protects it the same way.
- **Visibility:** the node reports which base and SOC pack versions are active, and Gatekeeper and the app show which layer each rule came from.

Forking means copying the base pack and editing it. Rule changes need no code changes and no new TaraSec release.

### Publishing a SOC pack (implemented)

1. **Create a key once:** `python3 misc/operations_rule_packs.py keygen soc.seed`. Keep `soc.seed` secret. It prints the `public_key` and `kid`.
2. **Fork** `misc/operations-rules/base.json` and set `"pack": "<name>"` and `"version": N`. Raise `version` on every change. Rules use the format from section 4. Optional `"overrides"` (same shape as the owner's) set who is asked when the owner has no matching override.
3. **Sign:** `python3 misc/operations_rule_packs.py sign soc.seed pack.json pack.signed.json`. Check it with `verify <public_key> pack.signed.json`.
4. **Each server owner pins the key** in `/etc/tarasec/operations-commands.json`:
   ```json
   "soc_packs": {"<name>": {"key": "<public_key hex>", "may_set_always_run": false}}
   ```
5. **Install** the signed file as `/etc/tarasec/operations-rules/soc/<name>.json` (root, not group/world writable).

**What the worker checks:**
- The signature against the pinned key, and that the pack name matches.
- **No rollback:** an older version, or the same version with different content, is refused.
- **Delegation:** `always_run` rules count only with `may_set_always_run: true`. Those grants enter the root record when the version is accepted, and are dropped when the pack changes or disappears.
- **Status:** the node reports active and refused packs in its status (`command_approvals.rule_packs`).

## 10. Implementation stages

1. Migration for both tables, the Perl bridge, the authority file loader with validation, and the base rule pack with its loader and merge logic.
2. Worker: matching, root record, the five choices, the step-in ladder, AI delay, expiry, tripwire. Unit tests for matching specificity, tightening versus relaxing, and every tripwire case.
3. Gatekeeper page: pending asks and the command list, with the choices allowed for the unverified channel and stricter flag changes.
4. App channel over TSEC1, once the Flowise broker from #379 exists.

## 11. Decisions (operator, 2026-11-30)

1. **Run on unverified channels:** allowed by default, in Gatekeeper and on the tarasec.org page as well as in the app. Always run stays limited to the verified app.
2. **Never and patterns:** Never applies to any matching rule, including placeholder and `{*}` rules.
3. **Who is asked:** stays in the authority file for now. Choosing Always ask does not change the configured approver.
4. **SOCs will fork and change the rules for their servers** (section 9). Rules are layered, signed data packs. The owner delegates explicitly before a SOC pack can set `always_run`.
