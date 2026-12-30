<?php

/*
 * Live Gatekeeper tag status.
 *
 * Keep assessment logic in taraLib.php::getTagData(). The previous version
 * repeated its queries here, with different freshness and precedence rules from
 * the app.
 */

/*
 * AJAX normally loads taraLib.php through gatekeeper/ajax.php. Resolve it
 * directly as well so this endpoint fails clearly if a deployment copied only
 * the gatekeeper subtree and left the shared library behind.
 */
if (!function_exists('getTagData')) {
    $taraLib = dirname(__DIR__, 2).'/taraLib.php';
    if (is_readable($taraLib)) {
        require_once $taraLib;
    }
}

function tagStatus()
{
    if (!function_exists('getTagData')) {
        CXmlCommand::setInnerHTML(
            "tagStatus",
            "",
            '<font color="red">Status unavailable: server files are out of sync.</font>'
        );
        return;
    }

	$data = getTagData();

	$senderIp = htmlspecialchars(getSenderIp(), ENT_QUOTES, 'UTF-8');
	$severity = (int)($data["severity"] ?? 0);
	$hackAge = (int)($data["hackReportSecondsSince"] ?? -1);
	$infectionSeverity = (int)($data["infectionSeverity"] ?? -1);
	$infectionDisabled = (int)($data["infectionDisabled"] ?? 0);

	if ($hackAge >= 0) {
		$source = "hack report";
		$age = $hackAge;
	} elseif ($infectionSeverity >= 0) {
		$source = "local infection record";
		$age = -1;
	} else {
		$source = "no threat evidence";
		$age = -1;
	}

	if ($severity > 1) {
		$status = '<font color="red">YOU ARE TAGGED</font><br>Severity: '.$severity;
	} elseif ($severity === 1) {
		$status = '<font color="green">You are clean</font><br>(restricted tag: SSH may be unavailable)';
	} else {
		$status = '<font color="green">You are clean</font>';
	}

	if ($infectionDisabled) {
		$status .= '<br>Local infection record is disabled.';
	}

	$status .= '<br>Evidence: '.htmlspecialchars($source, ENT_QUOTES, 'UTF-8');
	if ($age >= 0) {
		$status .= ' · '.$age.' sec ago';
	}
	$status .= '<br>IP: '.$senderIp;

	CXmlCommand::setInnerHTML("tagStatus", "", $status);
}

?>
