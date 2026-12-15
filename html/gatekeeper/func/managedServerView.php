<?php
// Special servers (AI, mail, log archive) run misc/managed_server instead of
// crontasks.pl. Their heartbeat has role "managed_server" and a list of their
// own checks. tarakernel, taralink, cron and the TaraSec database are not
// expected there, so those dots are left out instead of shown as failures.

function isManagedServerStatus($status)
{
    return is_array($status) && (($status['role'] ?? '') === 'managed_server');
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
