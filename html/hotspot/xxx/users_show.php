<?php
require_once __DIR__ . '/../google_usage.php';

function users_show()
{
	if (!isSuperUser())
	{
		print "Aborting";
		return;
	}

	$szUser = request("nm");
	$szUserEsc = htmlspecialchars($szUser, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

	print "Usage information for $szUserEsc";
	$pDb = new CDb;
	$cGoogle = googleUsage($pDb, $szUser);
	$szChangePw = '<a href="index.php?f=users_chpw&nm='.rawurlencode($szUser).'">Change password</a>';
	$cUser = $pDb->fetch("select password='' as googleOnly from hotspotSubscriber where username=:name limit 1", array(":name" => $szUser));
	$bGoogleOnly = $cUser && (int)$cUser["googleOnly"] === 1;
	if (!$cGoogle && !$bGoogleOnly)
		print str_repeat("&nbsp;", 10).$szChangePw;
	print "<br><br>";

	$cFlds = array(":name" => $szUser);
	$cFetched = $pDb->fetch(
		"select username, email, lastLogin, confirmedTime, subscriptionType, expiryTime, quotaMB, round(coalesce(usageMB,0),1) as usageMB, round(coalesce(quotaMB,0)-coalesce(usageMB,0),1) as quotaLeft, cast(enabled as unsigned) as enabled from hotspotSubscriber where username=:name limit 1",
		$cFlds
	);
	if (!$cFetched)
	{
		print "Problems fetching hotspot subscriber data! Aborting";
		return;
	}

	$bQuotaLeft = ((float)$cFetched["quotaLeft"] > 0);
	$szMbLeft = ($bQuotaLeft?"":'<font color="red">').htmlspecialchars((string)$cFetched["quotaLeft"]).($bQuotaLeft?"":'</font>');

	$szEmail = trim((string)$cFetched["email"]);
	$szRows = tr(td("Enabled:").td(((int)$cFetched["enabled"] === 1)?"Yes":red("No"))) .
		tr(td("Confirmed:").td(!empty($cFetched["confirmedTime"])?htmlspecialchars((string)$cFetched["confirmedTime"]):red("No"))) .
		tr(td("Email:").td($szEmail === ""?"Not registered (needed for Google login)":htmlspecialchars($szEmail, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'))) .
		tr(td("Last login:").td(empty($cFetched["lastLogin"])?"Never":htmlspecialchars((string)$cFetched["lastLogin"]))) .
		tr(td("Google login:").td($cGoogle?"Last used ".htmlspecialchars((string)$cGoogle["lastLogin"])." (".(int)$cGoogle["logins"]." in total)":"No use recorded")) .
		($bGoogleOnly?tr(td("Password login:").td("No, Google only")):($cGoogle?tr(td("Password login:").td("Also possible. ".$szChangePw)):"")) .
		tr(td("Total quota (MB):").td(htmlspecialchars((string)$cFetched["quotaMB"]),1,'align="right"')) .
		tr(td("Total used (MB):").td(htmlspecialchars((string)$cFetched["usageMB"]),1,'align="right"')) .
		tr(td("Quota left (MB):").td($szMbLeft,1,'align="right"').td("&nbsp;"));

	$szRows .= tr(td('<form action="index.php?f=users_subQuota&name='.rawurlencode($szUser).'" method="post">Add quota (in MB) &nbsp;<input name="quota" size="12"><button type="submit">Submit</button></form>',2));

	$cTypes = array(
		"quota" => "User has access until quota (megabytes of data) is used",
		"expiry" => "User has access until a specified date and time",
		"limited" => "Access until either quota or specified expiry reached"
	);
	$szOptions = "";
	foreach ($cTypes as $szValue => $szLabel)
	{
		$szSelected = ((string)$cFetched["subscriptionType"] === $szValue)?' selected="selected"':'';
		$szOptions .= '<option value="'.$szValue.'"'.$szSelected.'>'.htmlspecialchars($szLabel).'</option>';
	}
	$szChangSubTypeForm = '<form action="index.php?f=users_changesubtype&nm='.rawurlencode($szUser).'" method="post"><select name="subscriptionType">'.$szOptions.'</select><button type="submit">Submit</button></form>';

	$szRows .= tr(td("Subscription type:").td($szChangSubTypeForm));
	$szExpiry = empty($cFetched["expiryTime"])?red("Not set"):htmlspecialchars((string)$cFetched["expiryTime"]);
	$szRows .= tr(td("Expiry time:").td($szExpiry."&nbsp;".a("[Add time]",func("users_addtime&name=".$szUser))));

	print table($szRows);
	showUsageHistoryFor($szUser);
}

?>