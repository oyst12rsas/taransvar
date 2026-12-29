<?php
//setDbSrv
require_once "gate_lib.php";

function setDbSrv()
{
    $szIP = netbird_ipv4();
    $publicIP = lan_ipv4();
    if (!$szIP) {
        http_response_code(503);
        print 'Connect NetBird before assigning the central database address.';
        return;
    }
    print "should set $szIP as global DB server";

    $conn = getConnection();
    $szSQL = "update setup set globalDb1ip = inet_aton(?), adminIP = inet_aton(?), publicIP = inet_aton(?)";
    $stmt = $conn->prepare($szSQL);
	$stmt->bind_param("sss", $szIP, $szIP, $publicIP);
	$stmt->execute();

}

?>
