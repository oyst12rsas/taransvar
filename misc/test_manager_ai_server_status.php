<?php
declare(strict_types=1);
require_once __DIR__.'/../html/script/managerAiServerStatus.php';
function expect(bool $ok, string $why): void { if (!$ok) throw new RuntimeException($why); }

$now = strtotime('2026-12-12T10:15:30Z');
$snapshot = [
    'schema' => 'tarasec.ai_status.v1',
    'generated' => '2026-12-12T10:15:00Z',
    'dispatcher' => ['state' => 'ok', 'version' => '1.4.2'],
    'queue' => ['depth' => 3, 'running' => 1, 'oldest_wait_s' => 12.5],
    'models' => [['id' => 'gemma3:4b', 'state' => 'online', 'loaded' => true, 'ctx' => 32768]],
    'lanes' => [
        ['name' => 'operations', 'state' => 'enabled', 'model' => 'gemma3:4b', 'ctx' => 32768,
         'calls_24h' => 90, 'failed_24h' => 2, 'cut_prompts_24h' => 0, 'escalated_24h' => 7,
         'median_s' => 5.0, 'p95_s' => 14.2],
        ['name' => 'global_security', 'state' => 'disabled'],
    ],
    'host' => ['cpu_pct' => 37.5, 'load' => [1.2, 0.9, 0.7], 'mem_used_mb' => 9000, 'mem_total_mb' => 32000],
    'gpus' => [['name' => 'RTX 3060', 'util_pct' => 81, 'vram_used_mb' => 9800, 'vram_total_mb' => 12288,
                'power_w' => 120.4, 'temp_c' => 66, 'uuid' => 'GPU-secret', 'pci' => '0000:01:00.0']],
    'prompt' => 'must never pass', 'internal_url' => 'http://10.0.0.5:11434',
];

$dir = sys_get_temp_dir().'/ai-status-test-'.getmypid();
@mkdir($dir);
$file = "$dir/ai-status.json";
try {
    expect(managerAiServerStatus("$dir/missing.json", $now) === null, 'No file means no ai key (ordinary node)');

    file_put_contents($file, json_encode($snapshot));
    $ai = managerAiServerStatus($file, $now);
    expect($ai['ok'] === true && $ai['ageSeconds'] === 30 && $ai['stale'] === false, 'Fresh snapshot is ok and not stale');
    expect($ai['dispatcher']['state'] === 'ok' && $ai['queue']['depth'] === 3, 'Dispatcher and queue pass');
    expect($ai['models'][0]['id'] === 'gemma3:4b' && $ai['models'][0]['loaded'] === true, 'Model passes');
    expect($ai['models'][0]['etaSeconds'] === null, 'Missing value is null, not zero');
    expect($ai['lanes'][1]['calls24h'] === null && $ai['lanes'][1]['state'] === 'disabled', 'Sparse lane keeps nulls');
    expect($ai['gpus'][0]['vramTotalMb'] === 12288 && !isset($ai['gpus'][0]['uuid']) && !isset($ai['gpus'][0]['pci']),
        'GPU device identifiers are dropped');
    $json = json_encode($ai);
    expect(!str_contains($json, 'must never pass') && !str_contains($json, '10.0.0.5'), 'Unknown fields never pass');

    $bad = $snapshot;
    $bad['models'][0]['state'] = 'exploded';
    $bad['host']['cpu_pct'] = 250;
    $bad['gpus'][0]['name'] = '<script>';
    $bad['queue']['depth'] = '3';
    file_put_contents($file, json_encode($bad));
    $ai = managerAiServerStatus($file, $now);
    expect($ai['models'][0]['state'] === 'unknown', 'Unknown state becomes unknown');
    expect($ai['host']['cpuPercent'] === null && $ai['queue']['depth'] === null, 'Out-of-range or mistyped numbers become null');
    expect($ai['gpus'][0]['name'] === null, 'Unsafe text is dropped');

    $old = $snapshot; $old['generated'] = '2026-12-12T10:00:00Z';
    file_put_contents($file, json_encode($old));
    $ai = managerAiServerStatus($file, $now);
    expect($ai['ok'] === true && $ai['stale'] === true && $ai['ageSeconds'] === 930, 'Old snapshot is marked stale');

    file_put_contents($file, '{not json');
    expect(managerAiServerStatus($file, $now) === ['ok' => false, 'error' => 'ai_status_invalid'], 'Broken JSON is reported');
    file_put_contents($file, json_encode(['schema' => 'other'] + $snapshot));
    expect(managerAiServerStatus($file, $now)['error'] === 'ai_status_invalid', 'Wrong schema is reported');
    file_put_contents($file, str_repeat(' ', TARASEC_AI_STATUS_MAX_BYTES + 1));
    expect(managerAiServerStatus($file, $now)['error'] === 'ai_status_too_large', 'Oversized file is refused');

    $many = $snapshot;
    $many['gpus'] = array_fill(0, 30, $snapshot['gpus'][0]);
    file_put_contents($file, json_encode($many));
    expect(count(managerAiServerStatus($file, $now)['gpus']) === 8, 'Lists are bounded');
} finally {
    @unlink($file);
    @rmdir($dir);
}
echo "AI server status: missing file, cleaning, nulls, identifier removal, staleness, errors and bounds passed\n";
