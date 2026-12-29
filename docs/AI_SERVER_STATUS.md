# AI server status in the app

Status: implemented on the node and app side. The AI server (server_ai on flowise) still has to write the snapshot.

## Purpose

flowise is a special node: besides the ordinary health fields, the owner needs to see whether the AI dispatcher, its queue, models, lanes and GPUs are working. This status travels over the app's **regular management connection**, the same one that shows Status / Units. No new port, login or token.

## How it flows

1. **server_ai writes a snapshot** to `/run/tarasec/ai-status.json` about once a minute. It writes a temporary file in the same directory and renames it, so a reader never sees half a file. The directory is `0755` and the file `0644`, so the web server can read it. Nothing else is needed: `/run` is cleared at boot, and a missing file just means "no AI status".
2. **The node adds it to the overview.** `html/script/managerOverview.php` reads the file through `html/script/managerAiServerStatus.php` and adds the cleaned result as `local.ai`. Nodes without the file get no `ai` key, so ordinary nodes are unchanged.
3. **The app shows an "AI server" card** in the Status pane when `local.ai` is present.

The app sits behind NAT and fetches; flowise only keeps the file fresh. A snapshot older than 180 seconds is marked `stale`, and the app shows it as stale instead of healthy.

## Snapshot format (written by server_ai)

```json
{
  "schema": "tarasec.ai_status.v1",
  "generated": "2026-12-12T10:15:00Z",
  "dispatcher": {"state": "ok", "version": "1.4.2"},
  "queue": {"depth": 3, "running": 1, "oldest_wait_s": 12.5},
  "models": [
    {"id": "gemma3:4b", "state": "online", "loaded": true, "ctx": 32768, "eta_s": null}
  ],
  "lanes": [
    {"name": "operations", "state": "enabled", "model": "gemma3:4b", "ctx": 32768,
     "calls_24h": 90, "failed_24h": 2, "cut_prompts_24h": 0, "escalated_24h": 7,
     "median_s": 5.0, "p95_s": 14.2}
  ],
  "host": {"cpu_pct": 37.5, "load": [1.2, 0.9, 0.7], "mem_used_mb": 9000, "mem_total_mb": 32000},
  "gpus": [
    {"name": "RTX 3060", "util_pct": 81, "vram_used_mb": 9800, "vram_total_mb": 12288,
     "power_w": 120.4, "temp_c": 66}
  ]
}
```

| Field | Values |
|---|---|
| `schema` | Must be `tarasec.ai_status.v1`, or the snapshot is rejected. |
| `generated` | UTC time the snapshot was taken (ISO 8601). Used for age and staleness. |
| `dispatcher.state` | `ok`, `degraded`, `down`, `unknown` |
| `models[].state` | `online`, `starting`, `offline`, `busy`, `disabled`, `unknown` (same states as `/v1/models` in the tarasec_AI design) |
| `lanes[].state` | `enabled`, `disabled`, `failing`, `unknown` |
| Counts `*_24h` | Over the last 24 hours. |
| `host`, `gpus` | Can come from `prep/telemetry/telemetry_probe.py` in tarasec_AI. List every physical GPU. |

Rules:

- **Unknown is `null`, never `0`.** Leave out or null anything not measured.
- **No content and no internals:** no prompts, replies, user or owner data, internal addresses, ports, tokens, GPU UUIDs or PCI addresses. The node drops every field not listed above, and text that isn't plain `A–Z a–z 0–9 . _ : / + ( ) -`.
- **Limits:** at most 64 KB, 20 models, 20 lanes and 8 GPUs. A wrong type or out-of-range number becomes `null`, an unknown state becomes `unknown`.

## What the app receives (`local.ai`)

The node renames fields to the app's camelCase and adds `ok`, `ageSeconds` and `stale`:

```json
{"ok": true, "schema": "tarasec.ai_status.v1", "generated": "2026-12-12T10:15:00+00:00",
 "ageSeconds": 30, "stale": false,
 "dispatcher": {"state": "ok", "version": "1.4.2"},
 "queue": {"depth": 3, "running": 1, "oldestWaitSeconds": 12.5},
 "models": [{"id": "gemma3:4b", "state": "online", "loaded": true, "contextTokens": 32768, "etaSeconds": null}],
 "lanes": [{"name": "operations", "state": "enabled", "model": "gemma3:4b", "contextTokens": 32768,
            "calls24h": 90, "failed24h": 2, "cutPrompts24h": 0, "escalated24h": 7,
            "medianSeconds": 5, "p95Seconds": 14.2}],
 "host": {"cpuPercent": 37.5, "load": [1.2, 0.9, 0.7], "memUsedMb": 9000, "memTotalMb": 32000},
 "gpus": [{"name": "RTX 3060", "utilPercent": 81, "vramUsedMb": 9800, "vramTotalMb": 12288, "powerW": 120.4, "tempC": 66}]}
```

If the file exists but can't be used, `local.ai` is `{"ok": false, "error": "ai_status_invalid" | "ai_status_too_large" | "ai_status_unreadable"}`, so the app can tell "AI status broken" from "not an AI server".

## Not covered here

GPU cost, rented-GPU start/stop and budgets stay in the admin-only pane described in tarasec_AI. They are not sent to the app.

Tests: `php -n misc/test_manager_ai_server_status.php`.
