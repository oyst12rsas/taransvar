<?php
// Validate model identities against the local evidence actually sent, not global
// context or a model's own explanation. Reject the whole result: dropping an
// invalid unit alone would leave its unsupported block recommendation intact.
function gatewayAiAllowedUnits(string $question): array
{
    $allowed = [];
    $local = false;
    foreach (explode("\n", $question) as $line) {
        if (str_starts_with($line, 'RECORDS: ')) {
            $title = substr($line, 9);
            $local = in_array($title, [
                'local stable unit summaries', 'local unit destination fingerprints',
                'owner-confirmed exact-unit reports',
                'local observations for exact demo correlation (bounded sample, not complete totals)'
            ], true);
            continue;
        }
        if (str_starts_with($line, 'GLOBAL TARASEC CONTEXT')) $local = false;
        if (!$local) continue;
        $row = json_decode($line, true);
        if (is_array($row) && gatewayAiUnitId($row['owner_id'] ?? null) && gatewayAiUnitId($row['unit_id'] ?? null)) {
            $allowed[(string)$row['owner_id'].':'.(string)$row['unit_id']] = true;
        }
    }
    return $allowed;
}

function gatewayAiIdentityConstraint(string $question): string
{
    $keys = array_keys(gatewayAiAllowedUnits($question));
    if (!$keys) {
        return "\nLOCAL IDENTITY AVAILABILITY: No stable local owner_id/unit_id pairs were supplied. " .
            "unit_assessments MUST be []. Do not claim a managed local unit is probing, infected or compromised. " .
            "Global context, demo sessions and previous severity cannot supply a missing local identity. " .
            "Assess any IP/node observations separately and state the missing evidence. " .
            "This does not establish that the gateway or its clients are clean.\n";
    }
    return "\nALLOWED LOCAL UNIT PAIRS (owner_id:unit_id): " . implode(', ', $keys) .
        ". Only assess these exact pairs where supported by observations; never invent identifiers or use example placeholders.\n";
}

function gatewayAiUnitsSupported(array $assessment, string $question): bool
{
    $allowed = gatewayAiAllowedUnits($question);
    foreach ($assessment['unit_assessments'] ?? [] as $unit) {
        if (!is_array($unit) || !gatewayAiUnitId($unit['owner_id'] ?? null) || !gatewayAiUnitId($unit['unit_id'] ?? null) ||
            !isset($allowed[(string)$unit['owner_id'].':'.(string)$unit['unit_id']])) return false;
    }
    return true;
}

function gatewayAiUnitId($id): bool
{
    return (is_int($id) || is_string($id)) && preg_match('/^[0-9]+$/D', (string)$id) === 1;
}

/* The assessment object from the model reply. Models sometimes wrap the JSON in a
   code fence, put a sentence before or after it, or both; take the first complete
   top-level object that decodes. Returns null when the reply holds none. */
function gatewayAiDecodeAssessment(string $text): ?array
{
    $text = trim($text);
    $direct = json_decode(preg_replace('/\s*```\s*$/', '', preg_replace('/^\s*```(?:json)?\s*/i', '', $text)), true);
    if (is_array($direct) && !array_is_list($direct)) return $direct;
    $length = strlen($text);
    for ($start = strpos($text, '{'); $start !== false; $start = strpos($text, '{', $start + 1)) {
        $depth = 0; $inString = false;
        for ($i = $start; $i < $length; $i++) {
            $c = $text[$i];
            if ($inString) {
                if ($c === '\\') $i++;
                elseif ($c === '"') $inString = false;
            } elseif ($c === '"') $inString = true;
            elseif ($c === '{') $depth++;
            elseif ($c === '}' && --$depth === 0) {
                $object = json_decode(substr($text, $start, $i - $start + 1), true);
                if (is_array($object) && !array_is_list($object)) return $object;
                break;
            }
        }
    }
    return null;
}

/* What an undecodable reply looked like, for the log: shape only, no content. */
function gatewayAiReplyShape(string $text): string
{
    $text = trim($text);
    $open = substr_count($text, '{'); $close = substr_count($text, '}');
    return 'length='.strlen($text).' braces='.$open.'/'.$close
        .' starts_with='.json_encode(substr($text, 0, 1)).' ends_with='.json_encode(substr($text, -1))
        .($open > $close ? ' (looks truncated)' : '');
}
