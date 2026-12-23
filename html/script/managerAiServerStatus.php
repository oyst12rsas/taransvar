<?php
declare(strict_types=1);

/*
 * AI server status for the app's management connection.
 *
 * A node that serves AI (today: flowise, running server_ai) writes a
 * content-free snapshot to TARASEC_AI_STATUS_FILE. managerOverview.php adds
 * the cleaned snapshot as `local.ai`, so the app shows an "AI server" card for
 * that node only. Ordinary nodes have no file and get no `ai` key.
 *
 * The snapshot is untrusted input: only the fields below pass, with fixed
 * types and bounded sizes. Unknown values are null, never zero. See
 * docs/AI_SERVER_STATUS.md for the format.
 */

const TARASEC_AI_STATUS_FILE = '/run/tarasec/ai-status.json';
const TARASEC_AI_STATUS_SCHEMA = 'tarasec.ai_status.v1';
const TARASEC_AI_STATUS_MAX_BYTES = 65536;
const TARASEC_AI_STATUS_STALE_SECONDS = 180;

const TARASEC_AI_MODEL_STATES = ['online', 'starting', 'offline', 'busy', 'disabled', 'unknown'];
const TARASEC_AI_SERVICE_STATES = ['ok', 'degraded', 'down', 'unknown'];
const TARASEC_AI_LANE_STATES = ['enabled', 'disabled', 'failing', 'unknown'];

function aiStatusText($value, int $max = 64): ?string
{
    if (!is_string($value)) return null;
    $value = trim($value);
    if ($value === '' || !preg_match('/^[A-Za-z0-9 ._:\/+()-]+$/', $value)) return null;
    return substr($value, 0, $max); // ASCII only, so bytes are characters
}

function aiStatusNumber($value, float $min = 0.0, float $max = 1.0e12): int|float|null
{
    if (is_bool($value) || !(is_int($value) || is_float($value))) return null;
    if (is_float($value) && !is_finite($value)) return null;
    if ($value < $min || $value > $max) return null;
    return is_float($value) ? round($value, 2) : $value;
}

function aiStatusEnum($value, array $allowed): string
{
    return is_string($value) && in_array($value, $allowed, true) ? $value : 'unknown';
}

function aiStatusBool($value): ?bool
{
    return is_bool($value) ? $value : null;
}

/** Keeps up to $max objects of a list, each cleaned by $clean. */
function aiStatusList($value, int $max, callable $clean): array
{
    if (!is_array($value) || !array_is_list($value)) return [];
    $out = [];
    foreach (array_slice($value, 0, $max) as $item) {
        if (is_array($item)) $out[] = $clean($item);
    }
    return $out;
}

/**
 * Cleans a decoded snapshot. Returns null when it is not a v1 snapshot.
 * $now is a Unix time, for the age and staleness.
 */
function cleanAiServerStatus($raw, int $now): ?array
{
    if (!is_array($raw) || ($raw['schema'] ?? null) !== TARASEC_AI_STATUS_SCHEMA) return null;
    $generated = is_string($raw['generated'] ?? null) ? strtotime($raw['generated']) : false;
    if ($generated === false) return null;
    $age = max(0, $now - $generated);

    $dispatcher = is_array($raw['dispatcher'] ?? null) ? $raw['dispatcher'] : [];
    $queue = is_array($raw['queue'] ?? null) ? $raw['queue'] : [];
    $host = is_array($raw['host'] ?? null) ? $raw['host'] : [];
    $load = $host['load'] ?? null;

    return [
        'schema' => TARASEC_AI_STATUS_SCHEMA,
        'generated' => gmdate('c', $generated),
        'ageSeconds' => $age,
        'stale' => $age > TARASEC_AI_STATUS_STALE_SECONDS,
        'dispatcher' => [
            'state' => aiStatusEnum($dispatcher['state'] ?? null, TARASEC_AI_SERVICE_STATES),
            'version' => aiStatusText($dispatcher['version'] ?? null, 40),
        ],
        'queue' => [
            'depth' => aiStatusNumber($queue['depth'] ?? null, 0, 1000000),
            'running' => aiStatusNumber($queue['running'] ?? null, 0, 10000),
            'oldestWaitSeconds' => aiStatusNumber($queue['oldest_wait_s'] ?? null, 0, 1.0e7),
        ],
        'models' => aiStatusList($raw['models'] ?? null, 20, fn(array $m) => [
            'id' => aiStatusText($m['id'] ?? null, 80),
            'state' => aiStatusEnum($m['state'] ?? null, TARASEC_AI_MODEL_STATES),
            'loaded' => aiStatusBool($m['loaded'] ?? null),
            'contextTokens' => aiStatusNumber($m['ctx'] ?? null, 0, 1.0e7),
            'etaSeconds' => aiStatusNumber($m['eta_s'] ?? null, 0, 86400),
        ]),
        'lanes' => aiStatusList($raw['lanes'] ?? null, 20, fn(array $l) => [
            'name' => aiStatusText($l['name'] ?? null, 40),
            'state' => aiStatusEnum($l['state'] ?? null, TARASEC_AI_LANE_STATES),
            'model' => aiStatusText($l['model'] ?? null, 80),
            'contextTokens' => aiStatusNumber($l['ctx'] ?? null, 0, 1.0e7),
            'calls24h' => aiStatusNumber($l['calls_24h'] ?? null, 0, 1.0e9),
            'failed24h' => aiStatusNumber($l['failed_24h'] ?? null, 0, 1.0e9),
            'cutPrompts24h' => aiStatusNumber($l['cut_prompts_24h'] ?? null, 0, 1.0e9),
            'escalated24h' => aiStatusNumber($l['escalated_24h'] ?? null, 0, 1.0e9),
            'medianSeconds' => aiStatusNumber($l['median_s'] ?? null, 0, 1.0e6),
            'p95Seconds' => aiStatusNumber($l['p95_s'] ?? null, 0, 1.0e6),
        ]),
        'host' => [
            'cpuPercent' => aiStatusNumber($host['cpu_pct'] ?? null, 0, 100),
            'load' => is_array($load) && array_is_list($load)
                ? array_map(fn($v) => aiStatusNumber($v, 0, 100000), array_slice($load, 0, 3)) : [],
            'memUsedMb' => aiStatusNumber($host['mem_used_mb'] ?? null),
            'memTotalMb' => aiStatusNumber($host['mem_total_mb'] ?? null),
        ],
        'gpus' => aiStatusList($raw['gpus'] ?? null, 8, fn(array $g) => [
            'name' => aiStatusText($g['name'] ?? null, 60),
            'utilPercent' => aiStatusNumber($g['util_pct'] ?? null, 0, 100),
            'vramUsedMb' => aiStatusNumber($g['vram_used_mb'] ?? null),
            'vramTotalMb' => aiStatusNumber($g['vram_total_mb'] ?? null),
            'powerW' => aiStatusNumber($g['power_w'] ?? null, 0, 5000),
            'tempC' => aiStatusNumber($g['temp_c'] ?? null, 0, 150),
        ]),
    ];
}

/**
 * Reads the snapshot. Returns null when the node has no AI status file (an
 * ordinary node), and an error object when the file exists but is unusable,
 * so the app can tell "no AI server" from "AI status broken".
 */
function managerAiServerStatus(string $path = TARASEC_AI_STATUS_FILE, ?int $now = null): ?array
{
    clearstatcache(true, $path);
    if (!is_file($path)) return null;
    $now ??= time();
    $size = @filesize($path);
    if ($size === false || $size > TARASEC_AI_STATUS_MAX_BYTES) {
        return ['ok' => false, 'error' => 'ai_status_too_large'];
    }
    $raw = @file_get_contents($path);
    if ($raw === false) return ['ok' => false, 'error' => 'ai_status_unreadable'];
    try {
        $decoded = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        return ['ok' => false, 'error' => 'ai_status_invalid'];
    }
    $clean = cleanAiServerStatus($decoded, $now);
    return $clean === null ? ['ok' => false, 'error' => 'ai_status_invalid'] : ['ok' => true] + $clean;
}
