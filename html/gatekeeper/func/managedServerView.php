<?php
// Status fields that do not apply to a server, and a server's own checks.
//
// Any server may list the status fields that do not apply to it in "na", for
// example a special server (misc/managed_server: AI, mail, log archive) that
// runs no tarakernel, taralink, crontasks.pl or TaraSec database. The DB server
// then shows no dot and no issue for those fields, instead of red or yellow.
//
// "checks" is a list of the server's own checks ({role, title, state, detail}),
// shown as one dot and, when not ok, one issue each.

// Field names, as keys. "upgrade" stands for the TaraSec upgrade dot.
function statusNotApplicable($status)
{
    $na = array();
    foreach (is_array($status['na'] ?? null) ? array_slice($status['na'], 0, 60) : array() as $field)
        if (is_string($field) && preg_match('/^[A-Za-z][A-Za-z0-9_]{0,31}$/D', $field)) $na[$field] = true;
    return $na;
}

// One entry per reported check: color, label and message, as plain text.
function managedServerChecks($status)
{
    $colors = array('ok' => 'green', 'warn' => 'yellow', 'unknown' => 'yellow', 'fail' => 'red');
    $checks = array();
    foreach (array_slice(is_array($status['checks'] ?? null) ? $status['checks'] : array(), 0, 60) as $check) {
        if (!is_array($check)) continue;
        $state = (string)($check['state'] ?? 'unknown');
        $label = substr(trim((string)($check['role'] ?? '').': '.(string)($check['title'] ?? 'check'), ': '), 0, 80);
        $checks[] = array('color' => $colors[$state] ?? 'yellow', 'label' => $label,
            'message' => substr((string)($check['detail'] ?? ''), 0, 200));
    }
    return $checks;
}

function managedServerDots($status)
{
    $html = '';
    foreach (managedServerChecks($status) as $check) {
        $title = htmlspecialchars($check['label'].' - '.$check['message'], ENT_QUOTES, 'UTF-8');
        $html .= '<span title="'.$title.'"><img src="img/'.$check['color'].'_dot.png" alt="'.$title.'"></span>';
    }
    return $html;
}
