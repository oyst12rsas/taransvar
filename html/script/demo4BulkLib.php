<?php
// Text that the policy hash covers. Must match policy_text() in misc/demo4_bulk_assess.py:
// rows in the given order, keys sorted, no spaces. Returns null for an invalid row.
function bulkCanonical(array $candidates): ?string {
    foreach ($candidates as &$row) {
        if (!is_array($row)) return null;
        ksort($row, SORT_STRING);
    }
    unset($row);
    $json = json_encode(array_values($candidates), JSON_UNESCAPED_SLASHES);
    return is_string($json) ? $json : null;
}
