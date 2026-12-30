<?php

require_once "getSenderIp.php";
require_once __DIR__."/hackReportEvidence.php";

/* The current severity of this connection according to hackReport, or "" when
 * there is no record or it is clean. */
function getTheTag($szIp, $szPort)
{
	$row = hackReportEvidence(getConnection(), $szIp, $szPort);
	return ($row && (int)$row["severity"] > 0) ? (string)(int)$row["severity"] : "";
}

function isTagged($szIp, $szPort)
{
	$szTheTag = getTheTag($szIp, $szPort);
    return ($szTheTag && $szTheTag != "");
}

function getUserTagged()
{
    $szIp = getSenderIp();
    $szPort = $_SERVER["REMOTE_PORT"] ?? 0;
    $bTagged = isTagged($szIp, $szPort);
    return $bTagged;
}

?>
