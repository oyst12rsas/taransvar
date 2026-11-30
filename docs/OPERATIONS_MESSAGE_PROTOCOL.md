# TaraSec operations message protocol, version 1 (TSEC1)

Status: **draft for review** by the Flowise broker owner and the app builder.
Discussion: issue #377. Applies to every TaraSec node.

Recommended by AI; not yet reviewed or authorized by the TaraSec team.

**Relation to other issues:** the request payload reuses the typed-evidence contract in #357 (`schema_version`, `request_type`, `evidence` array of `{type, data}` items, chatflow mapping kept in Flowise). TSEC1 adds the asynchronous mailbox transport, signatures, and approval messages around it. External-provider calls follow #372: they need owner consent or an explicit standing policy, and every result records its provenance.

MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Purpose and parties

TSEC1 carries asynchronous, signed messages between:

| Party | Identity | Role |
|---|---|---|
| Node operations worker | `node:<kid>` | Sends model requests and approval asks; runs approved commands |
| Routine model worker (Ollama via Flowise) | `ollama` | Answers `model_request` with a decision or `escalate` |
| Paid model worker | `paid-ai` | Answers escalated `model_request` and AI-tier `ask` |
| App | `app:<kid>` | Answers `ask` for the roles enrolled on the node |
| SOC client | `soc:<kid>` | Same, for the SOC role |
| Operator client | `operator:<kid>` | Same, for the operator role |

**Flowise is the broker.** It keeps one mailbox per identity and stores and forwards messages. It also runs the `ollama` and `paid-ai` workers and maps request **domains** to chatflows. Nodes never know chatflow IDs.

Every party is a client: it **posts** messages and **polls** its own mailbox. No party needs an inbound port.

**The broker is trusted for delivery, not for content.** It can delay or drop messages, but it cannot forge or alter them without detection, because every message is signed by its sender's key, and receivers check signatures only against keys they pinned themselves (section 7).

## 2. Wire format

A message on the wire is a JSON object:

```json
{"v":1,"kid":"<32 hex>","body":"<base64url>","sig":"<base64url>"}
```

| Field | Rule |
|---|---|
| `v` | Integer `1`. Receivers MUST reject other values. |
| `kid` | First 32 hex characters (lowercase) of SHA-256 of the sender's 32-byte Ed25519 public key. |
| `body` | base64url without padding (RFC 4648 §5) of the **exact body bytes**: a UTF-8 JSON object (section 3), at most 262144 bytes after decoding. |
| `sig` | base64url without padding of the 64-byte Ed25519 signature over `"TSEC1" || 0x00 || body_bytes`. |

**Signatures cover bytes, not re-serialized JSON.** Receivers MUST verify `sig` over the decoded `body` bytes exactly as received, and only then parse them. Nobody re-encodes the body, so Python and PHP JSON encoders never have to agree. The `TSEC1\0` prefix keeps these signatures from being valid in any other context.

## 3. Body

```json
{
  "v": 1,
  "id": "6f1c2a4e-8b3d-4c5a-9e7f-0a1b2c3d4e5f",
  "in_reply_to": null,
  "type": "model_request",
  "from": "node:65b60673d6ed884bf01c2c222d82ada0",
  "to": "ollama",
  "created": 1796025600,
  "expires": 1796029200,
  "payload": {}
}
```

| Field | Rule |
|---|---|
| `v` | `1`, the same as the wire `v`. |
| `id` | UUIDv4, lowercase. Unique per sender. |
| `in_reply_to` | `null`, or the `id` of the message being answered. Required for `model_reply`, `decision` and `cancel`. |
| `type` | One of `model_request`, `model_reply`, `ask`, `decision`, `result`, `cancel`. Receivers MUST reject unknown types. |
| `from` | The sender's identity. For `node:`, `app:`, `soc:` and `operator:` identities, the suffix MUST equal the wire `kid`. |
| `to` | Exactly one recipient identity. Fan-out is done by the sender posting one message per recipient. |
| `created`, `expires` | Integer Unix seconds. `expires > created`, and `expires - created ≤ 604800` (7 days). |
| `payload` | An object specific to the type (section 5). Receivers MUST ignore unknown payload fields. |

### Receiver checks, in order

1. The wire shape is valid, and `v == 1`.
2. `kid` is pinned for an identity (section 7). Unknown → drop.
3. `sig` verifies over `TSEC1\0 || body_bytes` with that key. Fails → drop, and log it as a security event.
4. Parse `body`. `from` must be consistent with the pinned identity, and `to` must be the receiver.
5. `created ≤ now + 300`, and `expires > now`.
6. `id` hasn't been seen before. Keep seen ids until their `expires`.
7. Type-specific checks (section 5).

A message that fails a check is dropped, never answered. Errors that matter for operations are reported through the node's normal issue reporting.

## 4. Broker API

All calls are HTTPS `POST`, with a JSON request and response, and `Authorization: Bearer <mailbox token>`. The broker binds each token to one identity at enrollment. Base path: `/mq/v1`.

### `POST /mq/v1/post`

```json
{"messages": [ <wire>, … ]}
```

- At most 20 messages per call.
- For each message, the broker MUST check: the wire shape, `v`, the body size, that the body parses, that `from` equals the token's identity, that `to` is a known identity, the `expires` window, and `id` uniqueness for that sender.
- The broker MAY verify `sig`, and SHOULD do so once it has the sender's public key from enrollment.

Response:

```json
{"ok": true, "accepted": ["<id>", …], "rejected": [{"id": "<id or null>", "code": "<code>"}]}
```

### `POST /mq/v1/poll`

```json
{"max": 50, "wait": 0}
```

- `max` is between 1 and 100. `wait` is between 0 and 25 seconds, for an optional long-poll.
- Response: `{"ok": true, "messages": [{"seq": 123, "msg": <wire>}], "more": false}`.
- A delivered message stays in the mailbox. It is delivered again after 120 seconds unless acked. Expired messages are deleted and never delivered.

### `POST /mq/v1/ack`

```json
{"seqs": [123, 124]}
```

Removes the messages from the caller's mailbox. Acking unknown seqs is not an error.

### Errors

HTTP 4xx/5xx with `{"ok": false, "code": "<code>"}`. Codes:

- `unauthorized`
- `bad_envelope`
- `too_large`
- `unknown_recipient`
- `sender_mismatch`
- `duplicate`
- `expired`
- `rate_limited`: HTTP 429, with `retry_after` in seconds
- `unavailable`: HTTP 503

**Limits:** the default per-token rate is 60 posts and 60 polls per minute. Mailbox depth is at most 10000 messages. When it's full, `post` to that recipient returns `rate_limited`.

## 5. Message types

### 5.1 `model_request` (node → `ollama` | `paid-ai`)

```json
{
  "schema_version": 1,
  "request_type": "operations_assessment",
  "domain": "services",
  "topic": "service-failed:example.service",
  "task": "Inspect this node.",
  "evidence": [{"type": "services", "data": {"failed": ["example.service"]}}],
  "task_state": {},
  "allowed_actions": ["report", "diagnostic", "escalate"],
  "attempt": 0,
  "correction": null
}
```

- **`schema_version`, `request_type`, `evidence`** are as defined in #357. `request_type` is `operations_activation` (with an empty `evidence` array) or `operations_assessment`. Each `evidence` item is `{"type": <evidence type>, "data": {…}}`, where the type is `disk`, `memory`, `syslog`, `warnings` or a value from the domain list below. Logs and warnings are bounded, redacted excerpts or summaries.
- **`domain`** is the main subject: one of `memory`, `disk`, `services`, `logs`, `network`, `security`, `reboot`, `upgrade`. The broker maps it to a chatflow. An unknown domain gets a `model_reply` with `error: unknown_domain`. Adding a domain means updating this document and both repos.
- **`topic`** matches `[a-z0-9:._-]{1,128}`. It is a grouping key within a domain.
- **`evidence`** items and **`task_state`** are untrusted data for the model. They MUST NOT contain credentials.
- **`allowed_actions`** is the list the reply may use. `escalate` is allowed only in requests to `ollama`.
- **`attempt`** is the round number within one assessment, starting at 0. **`correction`** is `null`, or a fixed validator message explaining why the previous reply in the same assessment was rejected. In that case the request's `in_reply_to` points to the rejected `model_reply`.

**Batching:** the broker MAY process requests with the same `domain` and `topic` together, to keep models in memory. It MUST send one reply per request. It MUST NOT put one node's `evidence` into the prompt or reply for a node of a different owner.

### 5.2 `model_reply` (`ollama` | `paid-ai` → node)

```json
{"decision": { … },
 "provenance": {"provider": "ollama", "model": "<exact model identifier>",
                "assessment_stage": "local_primary | escalated", "external_data_shared": false,
                "evidence_window": [1796025000, 1796025600], "assessed_at": 1796025610}}
```

or

```json
{"error": "unknown_domain | model_unavailable | context_exceeded | invalid_output"}
```

- **`decision`** is the operations decision object described in `docs/AI_OPERATIONS_MANUAL.md`: `action`, `reason` and `task_state`, plus fields specific to the action. It may also be `{"action": "escalate", "reason": …, "task_state": …}`.
- The node validates every decision itself. A reply is evidence, never authority.
- **`provenance`** is required on every `decision` reply, following #372. The node stores it with the issue history. `external_data_shared` is `true` for any reply produced by a provider outside TaraSec. The node never overwrites an earlier result with a later one; each is kept.
- **`context_exceeded`** MUST be returned instead of a truncated or empty answer when the prompt does not fit the model's context.

### 5.3 `ask` (node → approver identity, or `paid-ai`)

```json
{
  "issue_key": "service:example.service",
  "required_role": "soc",
  "argv": ["/usr/bin/systemctl", "restart", "example.service"],
  "argv_sha256": "<hex SHA-256 of the canonical argv, see below>",
  "rule": {"id": 42, "template": ["/usr/bin/systemctl", "restart", "{unit}"], "params": {"unit": "^example\\.service$"}},
  "reason": "…",
  "expected_result": "…",
  "recovery_plan": "…",
  "deadline": 1796029200
}
```

- **`argv_sha256`** is SHA-256 over the elements of `argv`, each encoded as UTF-8 and followed by a `0x00` byte.
- **`required_role`** is one of `ai`, `soc`, `operator`. A human client MUST render the command from `argv` in the signed body, never from text supplied by the broker.
- **Fan-out:** the node posts one `ask` per eligible approver identity. A higher role may answer a lower role's ask: `operator` ≥ `soc` ≥ `ai`.
- **`ai_delay_seconds`:** the `ask` to `paid-ai` is posted only after this many seconds, and only if no human has decided by then.

### 5.4 `decision` (approver → node)

`in_reply_to` is the `ask` id.

```json
{"verdict": "approve | deny", "argv_sha256": "<hex>", "role": "soc", "comment": "optional, ≤ 1000 chars"}
```

The node MUST accept a decision only if all of these hold:
- the sender's pinned identity holds `role`
- `role` ≥ the ask's `required_role`
- the role is allowed by the node's local configuration
- `argv_sha256` equals the node's own pending record (not the DB, not the broker)
- `deadline` has not passed
- the ask is still undecided

The first valid decision wins.

### 5.5 `cancel` (node → approver identities)

`in_reply_to` is the `ask` id. Payload: `{"reason": "decided | expired | superseded"}`. Clients remove the ask from their display.

### 5.6 `result` (node → the approver who decided)

```json
{"ask_id": "<id>", "exit_code": 0, "verified": true}
```

Optional and informational. Command output is never included.

## 6. Node behaviour (summary)

- **Each tick:** poll and verify the inbox, advance issue states (`awaiting_model`, `awaiting_approval`, `running`, `verifying`), post outgoing messages, ack processed seqs.
- **Pending first:** pending `model_request` and `ask` records are written to a root-only JSON file before posting, and before the DB. They are deleted when answered, cancelled or expired. The DB keeps the history. Rules looser than the local `new_command_owner` default stay in the root-only file while they are loose (command-registry tamper detection, covered in the follow-up design).
- **Budget:** only `paid-ai` requests count against the paid budget.
- **Consent for external providers** (#372): the node sends to `paid-ai` only when its local `escalation` policy is configured. That block is the owner's explicit standing policy, and it names the provider and its budget. When the owner has chosen per-request consent instead, the escalation becomes an `ask` to the operator showing the provider and the evidence fields that would leave TaraSec, and nothing is sent until that ask is approved. Evidence sent to `paid-ai` is minimized to the escalated issue.
- **Transport switch:** `model_transport` in `/etc/tarasec/operations-agent.json` is `sync_prediction` (the current blocking Flowise call, the default) or `mq_v1`. Nodes switch individually.

## 7. Keys and enrollment

- **Node key:** generated at install, as an Ed25519 seed in `/etc/tarasec/msg-node.key` (root, 0600). Only `kid` and the public key leave the node. The node registers with the broker through its existing enrollment and receives a mailbox token in `/etc/tarasec/msg-mailbox.token` (root, 0600).
- **Peer keys on the node:** `/etc/tarasec/msg-peers.json` (root, 0600) lists `{identity, role, public_key}`. Only root changes it, through an installer CLI or an operator-approved enrollment. Pinned keys are never taken from the broker.
- **Broker workers:** the public keys of `ollama` and `paid-ai` are shipped with the release, and they can be rotated by a release.
- **The node's key in the app:** pinned at enrollment, for example by QR code or by comparing the `kid` shown on the node console.
- **Rotation:** a peer may have two pinned keys during a rotation. Removing a key immediately invalidates pending decisions signed with it.

## 8. Security notes

- A compromised broker can delay, drop or replay messages. Signatures and the checks in section 3 cover forgery, tampering and replay. A delayed or dropped message shows up as an expired ask or request.
- Model replies are untrusted, whatever their signature says. The signature only proves which worker sent the reply.
- Web channels (Gatekeeper, the tarasec.org approval page) are not TSEC1. They cannot guarantee that the approver saw the command they approved, so nodes SHOULD allow them only for flags configured as low risk.
- Payloads may contain IP addresses, usernames and log excerpts. They MUST NOT contain credentials or private keys.

## 9. Test vector

Ed25519 with seed `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`:

- public key: `79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664`
- kid: `65b60673d6ed884bf01c2c222d82ada0`

Body bytes (one line, no trailing newline), SHA-256 `a936db5043f818d9976543c35a25ac559f50ce02e3e7d2a228d063baca7dc6cf`:

```
{"v":1,"id":"6f1c2a4e-8b3d-4c5a-9e7f-0a1b2c3d4e5f","in_reply_to":null,"type":"model_request","from":"node:65b60673d6ed884bf01c2c222d82ada0","to":"ollama","created":1796025600,"expires":1796029200,"payload":{"schema_version":1,"request_type":"operations_assessment","domain":"services","topic":"service-failed:example.service","task":"Inspect this node.","evidence":[{"type":"services","data":{"failed":["example.service"]}}],"task_state":{},"allowed_actions":["report","diagnostic","escalate"],"attempt":0,"correction":null}}
```

Signature (base64url) over `"TSEC1\0" || body`:

```
oipDsG0_6xJ_vr0R6K5ztPvEuU1X7XisdOF7hQTUlzlkSCCMxOwVyO9-Xbw_IevtHxLMskkjrNLc0jLoi8P-CA
```

Changing any byte of the body MUST make verification fail. The vector was produced with PyNaCl and verified with PHP `sodium_crypto_sign_verify_detached`.

### Reference verification

Python (PyNaCl):

```python
import base64, nacl.signing
def b64u(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
def verify(wire, public_key: bytes) -> bytes:
    body = b64u(wire['body'])
    nacl.signing.VerifyKey(public_key).verify(b'TSEC1\x00' + body, b64u(wire['sig']))
    return body  # parse only after verification
```

PHP (sodium):

```php
function tsec1_b64u(string $s): string { return base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true); }
function tsec1_verify(array $wire, string $publicKey): ?string {
    $body = tsec1_b64u($wire['body']); $sig = tsec1_b64u($wire['sig']);
    if ($body === false || $sig === false || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) return null;
    return sodium_crypto_sign_verify_detached($sig, "TSEC1\0" . $body, $publicKey) ? $body : null;
}
```

## 10. Open questions

1. Is the domain list complete, and which side picks the main domain when an issue spans several?
2. Should batching across nodes of the same owner be allowed by default, or only when the owner opts in?
3. Enrollment UX for the app and SOC keys on a node.
4. Should partner threat notices (UDP/5551) and sensor telemetry (TCP/5514) later move to this format, with a `threat` type?
