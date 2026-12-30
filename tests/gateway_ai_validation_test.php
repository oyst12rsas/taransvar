<?php
require __DIR__.'/../html/script/gatewayAiValidation.php';
$question = "RECORDS: local stable unit summaries\n".json_encode(['owner_id'=>'6','unit_id'=>'20'])."\nGLOBAL TARASEC CONTEXT\n".json_encode(['owner_id'=>9,'unit_id'=>30]);
foreach ([
    [[], true],
    [[['owner_id'=>6,'unit_id'=>20]], true],
    [[['owner_id'=>'6','unit_id'=>'20']], true],
    [[['owner_id'=>'owner_id_example','unit_id'=>'unit_id_example']], false],
    [[['owner_id'=>6,'unit_id'=>21]], false],
    [[['owner_id'=>9,'unit_id'=>30]], false],
    [[['owner_id'=>6,'unit_id'=>'100.68.22.33']], false],
    [[['owner_id'=>6]], false],
    [[null], false],
] as [$units,$expected]) {
    if (gatewayAiUnitsSupported(['unit_assessments'=>$units], $question) !== $expected) throw new RuntimeException('Unit identity validation regression');
}
echo "Gateway identity validation checks passed\n";

$empty = gatewayAiIdentityConstraint("RECORDS: local stable unit summaries\nGLOBAL TARASEC CONTEXT\n".json_encode(['owner_id'=>9,'unit_id'=>30]));
if (!str_contains($empty, 'unit_assessments MUST be []') || !str_contains($empty, 'does not establish')) throw new RuntimeException('Missing-evidence prompt regression');
$known = gatewayAiIdentityConstraint($question);
if (!str_contains($known, '6:20') || str_contains($known, '9:30')) throw new RuntimeException('Allowed-pair constraint regression');
if (gatewayAiUnitsSupported(['unit_assessments'=>[['owner_id'=>6,'unit_id'=>20]]], '')) throw new RuntimeException('Empty evidence accepted an invented identity');
echo "Empty-evidence and allowed-pair prompt checks passed\n";

$object = ['unit_assessments'=>[], 'summary'=>'quiet {not a brace issue}'];
$json = json_encode($object);
foreach ([
    $json,
    "```json\n$json\n```",
    "Here is the assessment:\n$json",
    "Here is the assessment:\n```json\n$json\n```\nLet me know if you need more.",
    "$json\nNote: no units were seen.",
    "The {braces} here are prose. $json",
] as $reply) {
    if (gatewayAiDecodeAssessment($reply) !== $object) throw new RuntimeException('Wrapped assessment JSON was not recovered: '.$reply);
}
foreach (['', 'No JSON at all', '{"unit_assessments": [', '[1,2,3]', '```json\n{"a": }\n```'] as $reply) {
    if (gatewayAiDecodeAssessment($reply) !== null) throw new RuntimeException('Invalid reply accepted: '.$reply);
}
if (!str_contains(gatewayAiReplyShape('{"a": [1'), 'looks truncated') || str_contains(gatewayAiReplyShape('{"secret":"x"}'), 'secret'))
    throw new RuntimeException('Reply shape log regression');
echo "Assessment JSON extraction checks passed\n";
