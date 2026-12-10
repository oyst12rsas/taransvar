<?php

/*
	- db.pl should open access to RADIUS routers based on info in nas table... 
	- Upload Location info to server and valid user names.. 
*/

//No open session found
//Unknown selection
//Doesn't show admin user name even if only....

require_once "radiuslib.php";

class CSystem
{
	function layoutStyle()	{ return "box"; }
	function getLanguageCode() {return "ENG";}
	function getMainMenu()
	{ 
		return array( 
				array("class"=>"mnu_top", "script" => "index.php?f=main", "more"=>"", "txt"=>"Home"),
				array("class"=>"mnu_top", "script" => "index.php?f=users", "more"=>"", "txt"=>"Users"),
				array("class"=>"mnu_top", "script" => "index.php?f=list", "more"=>"", "txt"=>"Lists"),
				array("class"=>"mnu_top", "script" => "index.php?f=logs", "more"=>"", "txt"=>"Logs"),
				array("class"=>"mnu_top", "script" => "index.php?f=radius", "more"=>"", "txt"=>"RADIUS"),
				array("class"=>"mnu_top", "script" => "index.php?f=main_about", "more"=>"", "txt"=>"About")
			); 
	}
	
	function getSideMenu() 
	{
		$cParts = explode("_", get("f"));
		if (sizeof($cParts))
		{
			$szMenu = $cParts[0];
			switch ($szMenu)
			{
				case "main":
					$cArray = array( 
						array("class"=>"mnu_top", "script" => "index.php?f=main_partner", "more"=>"", "txt"=>"Partner")
						);
						
					if (isSuperUser())
					{
						$cArray = array_merge($cArray, array(
									array("class"=>"mnu_top", "script" => "index.php?f=main_setup", "more"=>"", "txt"=>"Setup"),
									array("class"=>"mnu_top", "script" => "index.php?f=fw_db", "more"=>"", "txt"=>"Firewall")
									));
					}
						
					return array_merge($cArray, array(array("class"=>"mnu_top", "script" => "index.php?f=main_log".(loggedIn()?"out":"in"), "more"=>"", "txt"=>"Log ".(loggedIn()?"out":"in"))));
				case "users":
					return array( 
						array("class"=>"mnu_top", "script" => "index.php?f=users_list", "more"=>"", "txt"=>"List"),
						array("class"=>"mnu_top", "script" => "index.php?f=users_add", "more"=>"", "txt"=>"Add"),
						array("class"=>"mnu_top", "script" => "index.php?f=users_groups", "more"=>"", "txt"=>"Groups"),
						array("class"=>"mnu_top", "script" => "index.php?f=users_active", "more"=>"", "txt"=>"Active"),
						array("class"=>"mnu_top", "script" => "index.php?f=users_sess", "more"=>"", "txt"=>"Sessions"),
						array("class"=>"mnu_top", "script" => "index.php?f=users_usage", "more"=>"", "txt"=>"Usage")
						
					); 
				case "list":
					return array( 
						array("class"=>"mnu_top", "script" => "index.php?f=main_partner", "more"=>"", "txt"=>"Partner"),
						array("class"=>"mnu_top", "script" => "index.php?f=main_xxx", "more"=>"", "txt"=>"??"),
						array("class"=>"mnu_top", "script" => "index.php?f=main_xxx", "more"=>"", "txt"=>"??"),
						array("class"=>"mnu_top", "script" => "index.php?f=main_xxx", "more"=>"", "txt"=>"??")
					); 
				case "logs":
					if (isSuperUser())
						return array( 
							array("class"=>"mnu_top", "script" => "index.php?f=logs_status", "more"=>"", "txt"=>"Status"),
							array("class"=>"mnu_top", "script" => "index.php?f=logs_load", "more"=>"", "txt"=>"Load"),
							array("class"=>"mnu_top", "script" => "index.php?f=logs_syslog", "more"=>"", "txt"=>"Syslog"),
							array("class"=>"mnu_top", "script" => "index.php?f=uselog_menu", "more"=>"", "txt"=>"Use logs")
							);
					else
						return array();
				case "radius":
					return array( 
						array("class"=>"mnu_top", "script" => "index.php?f=radius_wifi", "more"=>"", "txt"=>"Routers"),
						array("class"=>"mnu_top", "script" => "index.php?f=radius_users", "more"=>"", "txt"=>"Users"),
						array("class"=>"mnu_top", "script" => "index.php?f=radius_auth", "more"=>"", "txt"=>"Authentication log"),
						array("class"=>"mnu_top", "script" => "index.php?f=radius_acct", "more"=>"", "txt"=>"Accounting")
					); 
				case "fw":
					return array( 
						array("class"=>"mnu_top", "script" => "index.php?f=fw_db", "more"=>"", "txt"=>"Dashboard"),
						array("class"=>"mnu_top", "script" => "index.php?f=main_xxx", "more"=>"", "txt"=>"??"),
						array("class"=>"mnu_top", "script" => "index.php?f=main_xxx", "more"=>"", "txt"=>"??"),
						array("class"=>"mnu_top", "script" => "index.php?f=main_xxx", "more"=>"", "txt"=>"??")
					); 
					
				case "uselog":
					return array( 
						array("class"=>"mnu_top", "script" => "index.php?f=uselog_menu", "more"=>"", "txt"=>"Main"),
						array("class"=>"mnu_top", "script" => "index.php?f=uselog_last", "more"=>"", "txt"=>"Last reported"),
						array("class"=>"mnu_top", "script" => "index.php?f=uselog_arin", "more"=>"", "txt"=>"ARIN Lookups"),
						array("class"=>"mnu_top", "script" => "index.php?f=uselog_xxx", "more"=>"", "txt"=>"??")
					); 
					
					
				default: 
					return array();
			}
	
		}
	}
}

$pGlobalSystem = false;

class CXmlCommand {
	static function alert($szTxt) {print $szTxt;}
	static function flushXml() {}
}

function getSystem()
{
	global $pGlobalSystem;
	if (!$pGlobalSystem)
		$pGlobalSystem = new CSystem;
	return $pGlobalSystem; 
}

/*function getTxt($szTxt)
{	
	return $szTxt; //Supposed to handle translations
}*/

$bLoginFormPrinted = false;

function doLogin()
{
	global $bLoginFormPrinted;
	if ($bLoginFormPrinted)
		return;
	else
		$bLoginFormPrinted = true;
	
	//print "Your IP address is ".$_SERVER['REMOTE_ADDR']."<br>(".(isInternal()?"Inside firewall": "Outside firewall").")<br>";
	
/*	if (!isset($_GET["theCode"]))
	{
		print "Not logged in!!!";
		exit(0);
	}*/
	
	
	if (!isset($_GET["theCode"]) || (htmlspecialchars($_GET["theCode"]) != "hereIam"))
	{
		print "Please login";
		$szRows = tr(td("Username").td('<input name="name">')).
			tr(td("Password").td('<input name="pass" type="password">'));

		$szRows .= tr(td('<button type="submit">Submit</button>',2));					
		
		//Check if initial login
		$cFlds = array();
		$nUsers = CDb::getString("select count(*) from radcheck",$cFlds);
		if ($nUsers == 1 && onServer())//$_SERVER['REMOTE_ADDR'] == "127.0.0.1"))
		{
			$pDb = new CDb;
			$cRec = $pDb->fetch("select username, value from radcheck",$cFlds);
			$nUsers = CDb::getString("select count(*) from radcheck",$cFlds);
			$szTxt = "<br><br><b>NOTE! We have registered one test user for you.</b><br><br>
					Username: ".$cRec["username"]."<br>
					Password: ".$cRec["value"]."<br><br>
					You should not give this username to others, but rather click add user to register new users.<br><br>
					Good luck testing the system.<br><br>This message will disappear when you've registered new user. It will also only appear on this computer (and not from other computers you connect)<br>";
			$szRows .= tr(td($szTxt,2));
		}
		else
		{
			$szLoginMsg = CDb::getString("select loginmsg from hotspotSetup", $cFlds);
		
			$szTxt =  "<br>".$szLoginMsg; //If you don't yet have a user name, then you can obtain one by contacting the owner of this WiFi router. You may be granted a number of MB or unlimited access for a given time."; 
			$szRows .= tr(td($szTxt,2));
		}
		
		print '<form  action="index.php?f=main_subLogin" method="post">'.table($szRows).'</form>';

		//print "Wrong login!";
		
		
		
		return;//exit(0);
	}
	else
	{
		$_SESSION["loggedin"] = true;
		$_SESSION["superuser"] = true;
		print h1("Superuser login registered!");
		print "The code is: ".htmlspecialchars($_GET["theCode"])."<br>";
		unset($_SESSION["user"]);
	}
}

function createSessionAndGrantAccessTo($szName)
{
	//Set previous sessions inactive...
	setIpInactive($_SERVER['REMOTE_ADDR']);

	//Register session
	$pDb = new CDb;
	$cParam = array(":ip" => $_SERVER['REMOTE_ADDR'], ":username" => $szName);
	$pDb->execute("insert into session (ip, username, active) values (:ip, :username, 1)", $cParam);

	//Check give access
	//if (doGrantAccessOk($szName, $nSecondsUntilUpdate))
	if (grantedAccess($szName, $nSecondsUntilUpdate))	//Call this because checking if user has quota.....
	{
		//Printed by doGrantAccess: print h1("You will have access in $nSecondsUntilUpdate seconds.");
	}
	else
		if (!onServer())
			print "<font color=\"red\">You are logged in here, but your subscription is expired or no more quota, so access will not yet be granted. Please contact supervisor for instructions.</font>";
		else
			print "You're on the server, so no access is changed..";
}


function getSenderIp()
{
	if (!empty($_SERVER['HTTP_CLIENT_IP'])) {
    		$ip = $_SERVER['HTTP_CLIENT_IP'];
	} elseif (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
		$ip = $_SERVER['HTTP_X_FORWARDED_FOR'];
	} else {
    		$ip = $_SERVER['REMOTE_ADDR'];
 	}
 
 	if ($ip == "::1")	//inet6 - sometimes receives
 	{
	 	$ip = "127.0.0.1";
 	}
 	return $ip;
} 

function beingAttacked($bBefore)
{
	$cFlds = array();
	$szRows = "";
	$pDb = new CDb;	//Note, can't use db from caller... Result there gets distorted.
	if ($cFetched = $pDb->fetchNext("select count(*) as fails from loginAttempt where theTime > date_sub(now(), INTERVAL 10 MINUTE)", $cFlds))
	{
		$nLoginFails = $cFetched["fails"];
		if (!$bBefore && $nLoginFails > 5)
			print table(tr(td(red("$nLoginFails failing attempts to log in last 10 minutes. Suspending if more than 10.<br><br>"))));
		
		return ($nLoginFails > 10);
	}
	return 0;
}

function submitLogin($bBefore)
{
//	if (!$bBefore)
//		print "<h1>Supposed to submit login</h1>";
//	else
//		print "In submit";
		
	
		
	$szName = request("name");
	$szPass = request("pass");
	//print "Name: $szName<br>Pass: $szPass";

	if (beingAttacked($bBefore))
	{
		//print red("This Hotspot is currently under bruteforse attack so all login is disabled.");
		return;
	}

	$pDb = new CDb;
	$cFlds = array(":name"=>$szName);
	$szRows = "";
	if ($cFetched = $pDb->fetchNext("select value, confirmedTime, subscriptionType, expirytime, giveHoursAfterLogin from radcheck where username = :name and op = ':=' and attribute = 'Cleartext-Password'", $cFlds))
	{
		$szDbPass = $cFetched["value"];
		//print "From db: $szDbPass";
		
		if ($szPass != $szDbPass)
		{
			if (!$bBefore)
			{
				if (0)//onServer()) 
				{
					print red("Wrong user name/password, but it's not being recorded because you're on the server.");
				}
				else
				{
					$szSenderIp = getSenderIp();
					//print "IP: ".$szSenderIp."<br>";
					$cFlds = array(":name"=>$szName, ":pass"=>$szPass, ":ip"=>$szSenderIp);
					$pDb->doExec("insert into loginAttempt (userName, password, ip) values (:name, :pass, inet_aton(:ip))", $cFlds);
				}
				
				//print red("Sorry, error in username or password! ($szPass != $szDbPass)<br><br>");
				print red("Sorry, error in username or password!<br><br>");
				doLogin();
				//exit(0);
			}
			//else 
			//	print "wrong..";
		}
		else
		{
			if (!strlen($cFetched["confirmedTime"]))
			{
				if (!$bBefore)
				{
					print red("This user name is not yet confirmed. Please type confirmation code.");
					$szRows = tr(td("Confirmation code:").td('<input name="code"></input>'));
					$szRows .= tr(td('<button type="submit">Submit</button>',2));					
					$szRows .= tr(td("You may have received confirmation code to email or SMS depending on the current policy.",2));					
					print '<form  action="index.php?f=main_confCode&name='.$szName.'&pass='.$szPass.'" method="post">'.table($szRows).'</form>';
				}
				return;
			}
			
		
			if ($bBefore)
			{
				setLoggedIn($szName);
				//print "... session set..";
			}
			else
			{
				if (!strlen((isset($cFetched["expirytime"])?$cFetched["expirytime"]:"")) && ($cFetched["subscriptionType"] == "limited" || $cFetched["subscriptionType"] == "expiry"))
				{
					$cFlds = array(":user"=>$szName,":hours"=>$cFetched["giveHoursAfterLogin"]);
					$pDb->execute("update radcheck set expirytime = DATE_ADD(Now(), INTERVAL :hours HOUR) where username = :user", $cFlds);
				}
			
				createSessionAndGrantAccessTo($szName);
			}
		}
	}
	else
	{
		if (!$bBefore)
		{
			print red("Error in username or password!")."<br><br>";
			doLogin();
			//exit(0);
		}
	}
}


function listUsers()
{
	if (!isSuperUser())
		return; 	//Should report hacking..

	//print "In the function";
	//return;

	$pDb = new CDb;
	
	if (!$pDb)
	{
		print "Unable to login!";
		return;
	}
	
	$cFlds = array();
	$szRows = "";


	$szSQL = "select username, value as password, mbquota, round(mbusage,1) as theusage, if(isnull(confirmedTime),confirmCode,'') as theCode, subscriptionType, expirytime from radcheck order by username";
				/*.....,theusage from radcheck   left outer join 
					(select user, sum(theusage) as theusage from (			
						select user, left(yyyymmddhh,10) as thedate, max(mb) as theusage 
							from userusage group by user, left(yyyymmddhh,10) ) as t1 group by user 
					) as t2 on radcheck.username = t2.user;";*/


	while ($cFetched = $pDb->fetchNext($szSQL, $cFlds))
	{
		$szSubType = $cFetched["subscriptionType"];
		
		switch ($szSubType)
		{
			case "quota":
				$szSubField = td(($cFetched["mbquota"]>0?$cFetched["mbquota"]:red("No Quota")),1,'align="right"').td($cFetched["theusage"],1,'align="right"').td(a("[Add quota]",func("users_addquota&name=".$cFetched["username"])));
				break;
			case "expiry":
				$szSubFigÝ6öÚ$z{-®éÜj×DE"uÒ“°Ð Ð ’Få6W76–öä–BÒGF"ÓævWE7G&–ær‚'6VÆV7BÖ‚‡6W76–öä–B’g&öÒ6W76–öâv†W&R7F—fRÒæB•Ò¦—"ÂF4fÆG2“°Ð Ð ––b‚Få6W76–öä–B³Ð —°Ð ’òô6ÆV"FF&6Râââ Ð ’GWFFTF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#§6W76–B#ÓâFå6W76–öä–B“°Ð ’GWFFTF"ÓæW†V7WFR‚'WFFR6W76–öâ6WBÆ7G&WVW7BÒæ÷r‚’ÂÆöv÷WGF–ÖRÒæ÷r‚’Â7F—fRÒv†W&R6W76–öæ–BÒ§6W76–B"ÂF4fÆG2“°Ð ’ò÷&–çB%6W76–öâFå6W76–öä–BVæFVEÆâ#°Ð —ÐÐ –VÇ6PÐ —°Ð —&–çB%vV—&Bâââæò7F—fR6W76–öâf÷VæBFòVæEÆâ#°Ð —Ò¢ðÐ Ð ’òôæ÷r6WBÆÂ7F—fR6WGF–öç22–æ7F—fRââàÐ —6WD—–æ7F—fR‚Eõ4U%dU%²u$TÔõDUôDE"uÒ“°Ð —&WV—&T66W75WFFR‚“°Ð —ÐÐ§ÐÐ Ð Ð¦gVæ7F–öâÆöw4ÖVçR‚Ð§°Ð¢òð—&–çBƒ‚%ÆV6RÖ¶R–÷W"6VÆV7F–öâ–âÖVçRFòF†RÆVgBâ"“°Ð¢–æ6ÇVFR'‡‡‚öÆöw5÷7FGW2ç‡#°Ð¢Æöw5÷7FGW2‚“°Ð Ð§ÐÐ Ð Ð¦gVæ7F–öâ&F—W4ÖVçR‚Ð§°Ð —&–çBƒ‚%$D•U2"“°Ð —&–çB#Æ'#å$D•U2÷"Â%uVçFW'&—6UÂ"ÖVç2F†B6W&FRÂ'6W'fW%Â"†æFÆW2F†RWF†VçF–6F–öâ–ç7FVBöbF†R&÷WFW"v—F‚ Ð –—G2fÖ–Æ–"v”f’77v÷&BâF†—2v—fW2&WGFW"6V7W&—G’âÖ÷7BÖöFW&âv”f’&÷WFW'2†fRF†—26&–Æ—G’âF†R&F—W2&÷Fö6öÀÐ –Ç6ò7W÷'BÂ&66÷VçF–æuÂ"ÂÖVæ–ærF†B–÷R6â6WB–æF—f–GVÂV÷Ff÷"V6‚W6W"â&VçFÇ’ÂÖ÷7Bv”f’&÷WFW'2Fò Ð –æ÷B7W÷'BF†—2ÂF†÷Vv‚â†÷vWfW"Âv—F‚F†—26W'fW"ÂF†B—2æòÆöævW"&ö&ÆVÒÂ&V6W6RvRv–ÆÂ†æFÆRF†RV÷Fâ#°Ð§ÐÐ Ð¦gVæ7F–öâ6†÷uW6vT†—7F÷'”f÷"‚G7¥W6W"Ð§°Ð ––b‚G7¥W6W"ÓÒ&FÖ–â"bb&WVW7B‚'7W&R"’ÓÒ""Ð —°Ð ’G7¥&÷w2Ò#Æ'#ãÆ#å–÷Rw&RÆövvVB–â2FÖ–âÂ6ò6†÷v–ærF÷FÂöbÆÂW6W'3Âö#ââ…6†÷rÆ‡&VcÕÂ&–æFW‚ç‡öc×W6W'5÷6†÷rfæÓÖFÖ–âg7W&SÓÂ#æFÖ–âöæÇ“Âöâ“Æ'#â#°Ð ’G7¤fÆG2Ò"#°Ð ’F4fÆG2Ò'&’‚“°Ð —ÐÐ –VÇ6PÐ —°Ð ’G7¥&÷w2Ò"#°Ð ’G7¤fÆG2Ò'W6W"Ò§W6W"æB#°Ð ’F4fÆG2Ò'&’‚#§W6W""ÓâG7¥W6W"“°Ð —ÐÐ Ð ’G7¥5ÂÒ'6VÆV7BÆVgB‡———–ÖÖFF†‚Â2’2———–ÖÖFF†‚Â&÷VæB‡7VÒ†Ö"’Ã’27VÔÖ"g&öÒW6W'W6vRv†W&RG7¤fÆG25E%õDõôDDR‡———–ÖÖFF†‚ÂrU’ÒVÒÒVBTƒ¢V’r’âDDUõ5T"„äõr‚’Â”åDU%dÂ#B„õU"’w&÷W'’ÆVgB‡———–ÖÖFF†‚Ã2’÷&FW"'’———–ÖÖFF†‚FW63²#°Ð ’G7¤†÷W%5ÂÒ'6VÆV7BÆVgB‡———–ÖÖFF†‚Âb’2———–ÖÖFF†‚Â&÷VæB‡7VÒ†Ö"’Ã’27VÔÖ"g&öÒW6W'W6vRv†W&RG7¤fÆG25E%õDõôDDR‡———–ÖÖFF†‚ÂrU’ÒVÒÒVBTƒ¢V’r’âDDUõ5T"„äõr‚’Â”åDU%dÂ„õU"’w&÷W'’ÆVgB‡———–ÖÖFF†‚Ãb’÷&FW"'’———–ÖÖFF†‚FW63²#°Ð ’G7¥vVVµ5ÂÒ'6VÆV7BÆVgB‡———–ÖÖFF†‚Â’2———–ÖÖFF†‚Â&÷VæB‡7VÒ†Ö"’Ã’27VÔÖ"g&öÒW6W'W6vRv†W&RG7¤fÆG25E%õDõôDDR‡———–ÖÖFF†‚ÂrU’ÒVÒÒVBr’ãÒFFR„DDUõ5T"„äõr‚’Â”åDU%dÂtTT²’’w&÷W'’ÆVgB‡———–ÖÖFF†‚Ã’÷&FW"'’———–ÖÖFF†‚FW63²#°Ð ’GF"ÒæWr4F#°Ð ’G†÷W$F"ÒæWr4F#°Ð ’GvVV´F"ÒæWr4F#°Ð ’F4fWF6†VBÒF4†÷W$fWF6†VBÒF5vVV´fWF6†VBÒG'VS°Ð Ð —v†–ÆR‚F4fWF6†VBÇÂF4†÷W$fWF6†VBÇÂF5vVV´fWF6†VBÐ —°Ð ’F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚G7¥5ÂÂF4fÆG2“°Ð ’F4†÷W$fWF6†VBÒG†÷W$F"ÓæfWF6„æW‡B‚G7¤†÷W%5ÂÂF4fÆG2“°Ð ’F5vVV´fWF6†VBÒGvVV´F"ÓæfWF6„æW‡B‚G7¥vVVµ5ÂÂF4fÆG2“°Ð Ð ––b‚F5vVV´fWF6†VBÐ ’G7¥&÷rÒFB‚F5vVV´fWF6†VE²'———–ÖÖFF†‚%Ò’çFB‚F5vVV´fWF6†VE²'7VÔÖ"%ÒÃÂvÆ–vãÒ'&–v‡B"r“°Ð –VÇ6PÐ ’G7¥&÷rÒFB‚"fæ'7²"Ã"“°Ð Ð ’G7¥&÷rãÒFB‚"fæ'7²"“°Ð Ð ––b‚F4fWF6†VBÐ ’G7¥&÷rãÒFB‚F4fWF6†VE²'———–ÖÖFF†‚%Ò’çFB‚F4fWF6†VE²'7VÔÖ"%ÒÃÂvÆ–vãÒ'&–v‡B"r“°Ð –VÇ6PÐ ’G7¥&÷rãÒFB‚"fæ'7²"Ã"“°Ð Ð ’G7¥&÷rãÒFB‚"fæ'7²"“°Ð Ð ––b‚F4†÷W$fWF6†VBÐ ’G7¥&÷rãÒFB‚F4†÷W$fWF6†VE²'———–ÖÖFF†‚%Ò’çFB‚F4†÷W$fWF6†VE²'7VÔÖ"%ÒÃÂvÆ–vãÒ'&–v‡B"r“°Ð –VÇ6PÐ ’G7¥&÷rãÒFB‚"fæ'7²"Ã"“°Ð Ð ’G7¥&÷w2ãÒG"‚G7¥&÷r“°Ð —ÐÐ Ð —&–çB#Æ'#ãÆ'#â"æƒ‚$FFW6vR†–âÔ"“¢"’çF&ÆR‡G"‡F‚‚%W6vRÆ7BvVV²"Ã"ÂvÆ–vãÒ&6VçFW""r’çF‚‚"fæ'7²fæ'7²fæ'7²fæ'7²fæ'7²"’çF‚‚%W6vRÆ7B#B†÷W'2"Ã"ÂvÆ–vãÒ&6VçFW""r’çF‚‚"fæ'7²fæ'7²fæ'7²fæ'7²fæ'7²"’çF‚‚%W6vRÆ7B†÷W""Ã"ÂvÆ–vãÒ&6VçFW""r’’çG"‡F‚‚%F–ÖR"’çF‚‚%W6vR„Ô"’"’çF‚‚"fæ'7²"’çF‚‚%F–ÖR"’çF‚‚%W6vR„Ô"’"’çF‚‚"fæ'7²"’çF‚‚%F–ÖR"’çF‚‚%W6vR„Ô"’"’’âG7¥&÷w2“°Ð§ÐÐ Ð¦gVæ7F–öâ6†V6µ7—7FVÕv&æ–æw2‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã°Ð Ð ––b†—76WB‚EôtUE²'6VVâ%Ò’Ð —°Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦–B"ÓâEôtUE²'6VVâ%Ò³“°Ð ’GF"ÓæW†V7WFR‚'WFFR7—7FVÔÖW76vR6WB6VVâÒ"srv†W&R7—7FVÔÖW76vT–BÒ¦–B"ÂF4fÆG2“°Ð —ÐÐ Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚“°Ð ’G7¥&÷w2Ò"#°Ð —v†–ÆR‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚'6VÆV7B¢g&öÒ7—7FVÔÖW76vRv†W&R6VVâÒ"sr÷&FW"'’7—7FVÔÖW76vT–BFW62Æ–Ö—B#"ÂF4fÆG2’Ð —°Ð ’G7¥6VVäÆ–æ²Ò‚%µ6VVåÒ"Â&–æFW‚ç‡öcÖÖ–âg6VVãÒ"âF4fWF6†VE²'7—7FVÔÖW76vT–B%Ò“°Ð ’G7¤ÆötÆ–æ²Ò‡7G&ÆVâ‚F4fWF6†VE²'7—56æ6†÷E6V7F–öâ%Ò“ö‚%µ6VRÆöuÒ"Â&‡GG¢òó“"ãc‚ããö6v’Ö&–âöFV'Vw6W'fW#÷6V7F–öãÒ"âF4fWF6†VE²'7—7FVÔÖW76vT–B%Ò“¢""“°Ð ’G7¥&÷w2ãÒG"‡FB‚F4fWF6†VE²&7&VFVEF–ÖR%Ò’çFB‚F4fWF6†VE²&ÖW76vR%Ò’çFB‚F4fWF6†VE²&Æ7DF—66÷fW&VB%Ò’çFB‚F4fWF6†VE²&6÷VçB%Ò’çFB‚G7¤ÆötÆ–æ²’çFB‚G7¥6VVäÆ–æ²’“°Ð —ÐÐ Ð ––b‡7G&ÆVâ‚G7¥&÷w2’Ð —&–çBF&ÆR‡G"‡F‚‚%F–ÖR"’çF‚‚$ÖW76vR"’çF‚‚$Æ7B6VVâ"’çF‚‚$6÷VçB"’çF‚‚"fæ'7²"’çF‚‚"fæ'7²"’’âG7¥&÷w2“°Ð Ð§ÐÐ Ð¦gVæ7F–öâ6†V6´†466W72‚Ð§°Ð ’òô6†V6²–b–â66W72F&ÆRââàÐ ’F4'"Ò'&’‚#¦—"ÓâEõ4U%dU%²u$TÔõDUôDE"uÒ“°Ð ’Fä66W72Ò4F#£¦vWE7G&–ær‚'6VÆV7B†666W72g&öÒ66W72v†W&R—Ò¦—"ÂF4'"’³°Ð Ð ––b‚Fä66W72Ð —°Ð ’F4'"Ò'&’‚#§W6W""ÓâEõ4U54”ôå²'W6W"%Ò“°Ð ––b‚F466W74FFÒ4F#£¦fWB‚'6VÆV7B7V'67&—F–öåG—RÂW‡—'—F–ÖRÂ6öÆW66R†Ö'V÷FÃ’2Ö'V÷FÂ6öÆW66R†Ö'W6vRÂ’2Ö'W6vRÂÆ7G&WVW7BÀÐ ––b†Æ7G&WVW7BâDDUõ5T"„äõr‚’Â”åDU%dÂ„õU"’ÃÃ’2–çW6RÂ&÷VæB‡Væ—…÷F–ÖW7F×†æ÷r‚’’ÒVæ—…÷F–ÖW7F×†6öÆW66R†Æ7D66W75WFFRÂs#ÓÓ£r’’’26V6öæG56–æ6T66W75WFFRÂ Ð¢&÷VæB‡Væ—…÷F–ÖW7F×†æ÷r‚’’ÒVæ—…÷F–ÖW7F×†6öÆW66R†Æ7D66W75WFFUöÆÂÂs#ÓÓ£r’’’26V6öæG56–æ6UöÆÆVBÀÐ¢45B‡&WV—&W466W75WFFR2Tå4”täTB’2&WV—&W466W75WFFRÂ–b‡7V'67&—F–öåG—RÒwV÷FrÆ6öÆW66R†Ö'W6vRÃ’ÂÖ'V÷FÂ–b‡7V'67&—F–öåG—RÒvW‡—'’rÆW‡—'—F–ÖRâæ÷r‚’Â6öÆW66R†Ö'W6vRÃ’ÂÖ'V÷FäBW‡—'—F–ÖRâæ÷r‚’’’2æ÷DW‡—&V@Ð –g&öÒ&F6†V6²"¦ö–â6W76–öâ2öâ2çW6W&æÖRÒ"çW6W&æÖR¦ö–â†÷G7÷E6WGWv†W&R7F—fRÒæB"çW6W&æÖRÒ§W6W"÷&FW"'’6W76–öæ–BFW62Æ–Ö—B"ÂF4'"’Ð —°Ð —&–çB&VB‚%Væ&ÆRFòf–æB6W76–öâFFâG'’FòÆör÷WBæB&6²–âFò&Vv–â66W72â"“°Ð —&WGW&âfÇ6S°Ð —ÐÐ Ð¢òò&–çB$–çW6S¢"âF466W24FF²&–çW6R%Òâ#Æ'#â"àÐ¢òò$Æ7BW6S¢"âF466W74FF²&Æ7G&WVW7B%Òâ#Æ'#â"àÐ¢òò#Æ'#â#°Ð Ð¢ Ð¢–b‚F466W74FF²'6V6öæG56–æ6UöÆÆVB%Òâ’ Ð¢&–çB&VB‚$&6¶w&÷VæB&ö6W726VV×2æ÷BFò&R'Vææ–ær"’â#Æ'#äÆ7BöÆÂv2"âF466W74FF²'6V6öæG56–æ6UöÆÆVB%Òâ"6V6öæG2vòãÆ'#â#°Ð Ð¢–b‚F466W74FF²'&WV—&W466W75WFFR%Ò³Ð¢&–çB&VB‚$66W72WFFR—2VæF–ærâG'’v–â–â6V6öæG2ãÆ'#â"“°Ð Ð¢–b‚F466W74FF²'6V6öæG56–æ6T66W75WFFR%Ò³â#Ð¢&–çB&VB‚$66W72†2æ÷B&VVâWFFVBF†RÆ7B"âF466W74FF²'6V6öæG56–æ6T66W75WFFR%Òâ"6V6öæG2âÖ–&R–÷R6†÷VÆBG'’v–â–âÖ–çWFSòãÆ'#â"“°Ð Ð ––b‚F466W74FF²&–çW6R%Ò³Ð —°Ð —&–çB&VB‚$6öææV7F–öâ†2&VVâ–FÆRFöòÆöæræB†2&VVâ6Æ÷6VBâÆör÷WBæB&6²–âFò&Vv–â66W72â"“°Ð —&WGW&âfÇ6S°Ð —ÐÐ –VÇ6PÐ ––b‚F466W74FF²&æ÷DW‡—&VB%Ò³Ð —°Ð —&–çB&VB‚%7V'67&—F–öâ†2W‡—&VB÷"–÷R†fRW6VB–÷W"V÷Fâ"“°Ð —&WGW&âfÇ6S°Ð —ÐÐ —ÐÐ –VÇ6PÐ —&–çB%–÷R†fR66W72Fò–çFW&æWB#°Ð Ð ’òô–bæ÷BÂ6†V6²7V'67&—F–öâG—RÂV÷FÂW‡—'’æBÆ7B&WVW7BF–ÖRââââÂ†÷W"àÐ Ð —&WGW&âG'VS²òôF—7Æ—2W6R†—7F÷'’ââââ6†÷VÆB6†V6²–bF†W&Rw2BFòF—7Æ’–ç7FVBàÐ§ÐÐ Ð¦gVæ7F–öâÖ–äÖVçR‚Ð§°Ð —V÷FÆW75W6W$6öÖ–æt&6²‚“°Ð Ð ––b†ÆövvVD–â‚’Ð —°Ð ––b†6†V6´†466W72‚’Ð —6†÷uW6vT†—7F÷'”f÷"‚Eõ4U54”ôå²'W6W"%Ò“°Ð Ð ––b†—57WW%W6W"‚’Ð –6†V6µ7—7FVÕv&æ–æw2‚“°Ð —ÐÐ –VÇ6PÐ —&–çBƒ‚$Æöv–âFò6VRW6vR†—7F÷'’"“°Ð§ÐÐ Ð¦gVæ7F–öâ&–çDB‚Ð§°Ð —&–çB#Æ'#ãÆ'#åv÷VÆB–÷RÆ–¶RFò6†&R–÷W"÷vâ–çFW&æWB6öææV7F–öâv—F‚÷F†W'22'W6–æW73ò–÷R6âöb6÷W'6R6WBW–÷W"÷vâÆ–æR÷"–÷R6âÇ6ò6WBW–÷W"÷vâ6ö×WFW"Fò&W6VÆÂv†B–÷R&V6V—fRg&öÒF†—26öææV7F–öââÆWBW2¶æ÷r–b–÷Rw&R–çFW&W7FVBâ#² Ð§ÐÐ Ð¦gVæ7F–öâV÷FÆW75W6W$6öÖ–æt&6²‚Ð§°Ð ’òô6†V6²–bF†W&Rw2÷Vâ6W76–öâöâF†—2•â Ð ’G7¤—ÒEõ4U%dU%²u$TÔõDUôDE"uÓ°Ð¢òð—&–çB$6†V6¶–ær–b6öÖ–ær&6²gFW"V÷FW6VBââãÆ%#â#°Ð Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦—#ÓâG7¤—“°Ð Ð ’G7¥5ÂÒ'6VÆV7B6W76–öæ–BÂ2çW6W&æÖRÂÆ7G&WVW7BÂDDUõ5T"„äõr‚’Â”åDU%dÂ„õU"’2ä†÷W$vòÂ7V'67&—F–öåG—RÂW‡—'—F–ÖRÂ6öÆW66R†Ö'V÷FÃ’2Ö'V÷FÂ&÷VæB†6öÆW66R†Ö'W6vRÃ’Ã’2Ö'W6vRÂ&÷VæB†6öÆW66R†Ö'V÷FÃ’Ö6öÆW66R†Ö'W6vRÃ’Ã’2Ö&ÆVgBg&öÒ6W76–öâ2¦ö–â&F6†V6²"öâ"çW6W&æÖRÒ2çW6W&æÖRv†W&R—Ò¦—æB7F—fRÒæBÆöv÷WGF–ÖR—2çVÆÂ÷&FW"'’6W76–öæ–BFW62Æ–Ö—B#°Ð ––b‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚G7¥5ÂÂF4fÆG2’Ð —°Ð Ð ––b†ÆövvVD–â‚’Ð —°Ð ’G7¤×6rÒ$ÆövvVB–â2¢"âEõ4U54”ôå²'W6W"%Ó°Ð —ÐÐ –VÇ6PÐ —°Ð ’G7¤×6rÒ‚$Æör–â"Â&–æFW‚ç‡öcÖÖ–åöÆöv–â"“°Ð Ð ––b‡6VÆe&Vv—7G&F–öäVæ&ÆVB‚’Ð —°Ð ’G7¤×6rãÒ#Æ'#â"æ‚%&Vv—7FW"æWrW6W&æÖR"Â&–æFW‚ç‡öcÖÖ–å÷&Vr"’â#Æ'#â#°Ð —ÐÐ —ÐÐ Ð ’G7¥&÷w2ÒG"‡FB‚G7¤×6rÃ"’“°Ð Ð ––b‚—4–ç6–FR‚’Ð ’G7¥&÷w2ãÒG"‡FB‚#Æ'#ãÆ'#å–÷Rw&Ræ÷B–ç6–FRF†R&÷WFW"6òvöâwBÖ¶Rç’6†ævRç—v’âââãÆ'#â"Ã"’“°Ð Ð ’ò÷&–çB%6W76–öâf÷VæB‚"âF4fWF6†VE²'6W76–öæ–B%Òâ#¢"âF4fWF6†VE²'W6W&æÖR%Òâ"ÂÆ7B7F—fS¢"âF4fWF6†VE²&Æ7G&WVW7B%Òâ‡7G&6×‚F4fWF6†VE²&Æ7G&WVW7B%ÒÂF4fWF6†VE²&ä†÷W$vò%Ò’Ãò"†Ö÷&R#¢"†ÆW72"’â"F†ââ†÷W"vò’†öæR†÷W"vó¢"âF4fWF6†VE²&ä†÷W$vò%Òâ"“Æ'#ãÆ'#â#°Ð ’FeV÷FÒF4fWF6†VE²&Ö'V÷F%Ó°Ð ’FeW6vRÒF4fWF6†VE²&Ö'W6vR%Ó°Ð Ð —7v—F6‚‚F4fWF6†VE²'7V'67&—F–öåG—R%ÒÐ —°Ð –66R&W‡—'’# Ð ’G7¥&÷w2ãÒG"‡FB‚%–÷W"66W72W‡—&W3¢"’çFB‚‚F4fWF6†VE²&W‡—'—F–ÖR%ÒÓÒ""“÷&VB‚$W‡—'’FFRæ÷B–WB6WB"“§7V'7G"‚F4fWF6†VE²&W‡—'—F–ÖR%ÒÃÃb’ÃÂvÆ–vãÒ'&–v‡B"r’’àÐ —G"‡FB‚%F÷FÂFFW6VB6òf"—3¢"’çFB‚FeW6vRÃÂvÆ–vãÒ'&–v‡B"r’“°Ð –'&V³°Ð –66R'V÷F# Ð ’G7¥&÷w2ãÒG"‡FB‚%–÷W"F÷FÂV÷F6òf"—3¢"’çFB‚FeV÷FÃÂvÆ–vãÒ'&–v‡B"r’’àÐ —G"‡FB‚%F÷FÂFFW6VBf"—3¢"’çFB‚FeW6vRÃÂvÆ–vãÒ'&–v‡B"r’“°Ð Ð ’FdÆVgBÒF4fWF6†VE²&Ö&ÆVgB%Ó°Ð ’G7¥&÷w2ãÒG"‡FB‚‚FdÆVgCãÓò%V÷FÆVgC¢#¢sÆföçB6öÆ÷#Ò'&VB#ääõDRõdU%U4tSÂöföçCâr’’àÐ —FB‚‚FdÆVgCãò"#¢sÆföçB6öÆ÷#Ò'&VB#âr’âFdÆVgBâ‚FdÆVgCãò"#¢sÂöföçCâr’ÃÂvÆ–vãÒ'&–v‡B"r’“°Ð –'&V³°Ð –66R&Æ–Ö—FVB# Ð Ð ’FdÆVgBÒF4fWF6†VE²&Ö&ÆVgB%Ó°Ð Ð ––b‚FdÆVgCÃÓÐ ’G7¤6Æ÷6VBÒ&VB‚%–÷W"66÷VçB—26Æ÷6VB&V6W6RF†W&Rw2æòV÷FÆVgB"“°Ð –VÇ6PÐ ––b†W‡—&VB‚F4fWF6†VE²&W‡—'—F–ÖR%Ò’Ð ’G7¤6Æ÷6VBÒ&VB‚%–÷W"66÷VçB—26Æ÷6VB&V6W6R—Bw2W‡—&VB"“°Ð –VÇ6PÐ ’G7¤6Æ÷6VBÒ"#°Ð Ð ––b‡7G&ÆVâ‚G7¤6Æ÷6VB’Ð ’G7¥&÷w2ãÒG"‡FB‚G7¤6Æ÷6VBÂ"’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚%–÷W"66W72W‡—&W3¢"’çFB‚‚F4fWF6†VE²&W‡—'—F–ÖR%ÒÓÒ""“÷&VB‚$W‡—'’FFRæ÷B–WB6WB"“§7V'7G"‚F4fWF6†VE²&W‡—'—F–ÖR%ÒÃÃb’’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%–÷W"F÷FÂV÷F–Bf÷"6òf"—3¢"’çFB‚FeV÷FÃÂvÆ–vãÒ'&–v‡B"r’’àÐ —G"‡FB‚%F÷FÂFFW6VBf"—3¢"’çFB‚FeW6vRÃÂvÆ–vãÒ'&–v‡B"r’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚‚FdÆVgCãÓò%V÷FÆVgC¢#¢sÆföçB6öÆ÷#Ò'&VB#ääõDRõdU%U4tSÂöföçCâr’’àÐ —FB‚‚FdÆVgCãò"#¢sÆföçB6öÆ÷#Ò'&VB#âr’âFdÆVgBâ‚FdÆVgCãò"#¢sÂöföçCâr’ÃÂvÆ–vãÒ'&–v‡B"r’“°Ð Ð Ð –'&V³² Ð —ÐÐ Ð ’òô6†V6²–bÇ&VG’†266W72âàÐ ’F4fÆG2Ò'&’‚#¦—"ÓâEõ4U%dU%²u$TÔõDUôDE"uÒ“°Ð ’G7¤†466W72Ò4F#£¦vWE7G&–ær‚'6VÆV7B—g&öÒ66W72v†W&R—Ò¦—"ÂF4fÆG2“°Ð Ð¢òð––b‚7G&ÆVâ‚G7¤†466W72’Ð¢òð—°Ð¢òð’Få6V6öæG5VçF–ÅWFFRÒvWE6V6öæG5F–ÆÅWFFR‚“°Ð¢òð’G7¥&÷w2ãÒG"‡FB‚$66W726†÷VÆB&RWFFVB–âÇ7â–CÕÂ&6÷VçFF÷vçF–ÖW%Â#âFå6V6öæG5VçF–ÅWFFSÂ÷7ãâ6V6öæG2"Â"’“°Ð¢òð—ÐÐ¢òð–VÇ6PÐ¢òð’G7¥&÷w2ãÒG"‡FB‚%–÷R6†÷VÆB†fR66W72Fò–çFW&æWBæ÷r"Â"’“°Ð Ð —&–çBF&ÆR‚G7¥&÷w2“°Ð Ð¢òð––b‚7G&ÆVâ‚G7¤†466W72’Ð¢òð—&–çD6÷VçDF÷vä§2‚Få6V6öæG5VçF–ÅWFFRÂ&6÷VçFF÷vçF–ÖW""Â#ÆföçB6öÆ÷#ÕÂ'&VEÂ#ãÆ#å–÷R6âæ÷r&W72&Vg&W6‚FòWFFRW6vRFFÂö#ãÂöföçCãÆ'#â"“°Ð Ð Ð —ÐÐ –VÇ6PÐ —°Ð ’ò÷&–çB$æò÷Vâ6W76–öâf÷VæBââââÆ'#â#°Ð Ð ’F56WGWÒvWE6WGW‚“°Ð ––b‡7G&6×‚†—76WB‚F56WGW²'6VÆg&Vr%Ò“òF56WGW²'6VÆg&Vr%Ó¢""’Â&æöæR"’Ð —°Ð —&–çB#Æ'#â"æ‚%&Vv—7FW"æWrW6W&æÖR"Â&–æFW‚ç‡öcÖÖ–å÷&Vr"’â#Æ'#â#°Ð —ÐÐ Ð —&WGW&âfÇ6S°Ð —ÐÐ Ð —&WGW&âG'VS°Ð§ÐÐ Ð Ð¦gVæ7F–öâvWE7V'67&—F–öåG—TG&÷Æ—7B‚G7¤7W'&VçBÐ§°Ð ’F4VÆVÒÒ'&’‚'V÷F"Óâ%W6W"†266W72VçF–ÂV÷F†Öv'—FW2öbFF’—2W6VB"Â Ð ’&W‡—'’"Óâ%W6W"†266W72VçF–Â7V6–f–VBFFRæBF–ÖR"ÀÐ ’&Æ–Ö—FVB"Óâ$66W72VçF–ÂV—F†W"V÷F÷"7V6–f–VBW‡—'’&V6†VB"“°Ð Ð ’G7¥7V$G&÷Æ—7BÒsÇ6VÆV7BæÖSÒ'7V'G—R#âs°Ð Ð –f÷&V6‚‚F4VÆVÒ2G7¤¶W’ÓâG7¥fÇVRÐ —°Ð ’G7¥7V$G&÷Æ—7BãÒsÆ÷F–öâfÇVSÒ"râG7¤¶W’âr"râ‚G7¤¶W’ÓÒG7¤7W'&VçBò'6VÆV7FVB#¢""’âsârâG7¥fÇVRâsÂö÷F–öãâs°Ð —ÐÐ ’G7¥7V$G&÷Æ—7BãÒ#Â÷6VÆV7Câ#°Ð —&WGW&âG7¥7V$G&÷Æ—7C°Ð§ÐÐ Ð¦gVæ7F–öâ6öæf—&Ô6öFR‚Ð§°Ð ’G7¤æÖRÒ&WVW7B‚&æÖR"“°Ð ’G7¥72Ò&WVW7B‚'72"“°Ð ’G7¤6öFRÒ&WVW7B‚&6öFR"“°Ð ’GF"ÒæWr4F#°Ð Ð ’F4fÆG2Ò'&’‚#¦æÖR"ÓâG7¤æÖR“°Ð ––b‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚'6VÆV7BfÇVRÂ6öæf—&ÖVEF–ÖRÂ6öæf—&Ô6öFRÂw&öæt6öæd6öFT6÷VçBÂw&öæu77v÷&EF–ÖRÂw&öæu77v÷&D6÷VçBÂ&÷VæB†6öÆW66R†Ö'V÷FÃ’Ö6öÆW66R†Ö'W6vRÃ’Ã’2V÷FÆVgBg&öÒ&F6†V6²v†W&RW6W&æÖRÒ¦æÖRæB÷Òs£ÒræBGG&–'WFRÒt6ÆV'FW‡BÕ77v÷&Br"ÂF4fÆG2’Ð —°Ð ––b‚F4fWF6†VE²'w&öæt6öæd6öFT6÷VçB%Ò²F4fWF6†VE²'w&öæu77v÷&D6÷VçB%ÒâÐ —°Ð —&–çB&VB‚%FöòÖç’fÆ–ærGFV×G2ÆFVÇ’ÂFò6öæf—&Ö–ærW6W'2—2F—6&ÆVBâÆV6R7WW'f—6÷""“°Ð —&WGW&ã°Ð —ÐÐ Ð ’G7¤F%72ÒF4fWF6†VE²'fÇVR%Ó°Ð ––b‡7G&6×‚G7¤F%72ÂG7¥72’Ð —°Ð ’GF"ÓçWFFR‚'WFFR&F6†V6²6WBw&öæu77v÷&EF–ÖRÒ6öÆW66R‡w&öæu77v÷&EF–ÖRÆæ÷r‚’’Âw&öæu77v÷&D6÷VçBÒw&öæu77v÷&D6÷VçB²v†W&RW6W&æÖRÒ¦æÖR"ÂF4fÆG2“°Ð —&–çB&VB‚%w&öærW6W"æÖR÷"77v÷&B"“°Ð —ÐÐ –VÇ6PÐ —°Ð ––b‚7G&6×‚F4fWF6†VE²&6öæf—&Ô6öFR%ÒÂG7¤6öFR’Ð —°Ð ’GF"ÓæW†V7WFR‚'WFFR&F6†V6²6WB6öæf—&ÖVEF–ÖRÒæ÷r‚’v†W&RW6W&æÖRÒ¦æÖR"ÂF4fÆG2“°Ð —6WDÆövvVD–â‚G7¤æÖR“°Ð —&–çB%vVÆ6öÖR2&Vv—7FW&VBW6W"–÷R&Ræ÷rÆövvVB–âãÆ'#â#°Ð Ð ––b‚F4fWF6†VE²'V÷FÆVgB%Ò³âÐ —°Ð —&–çB%–÷R†fR"âF4fWF6†VE²'V÷FÆVgB%Òâ$Ô"Fò–÷W"F—7÷6ÂãÆ'#â#°Ð –7&VFU6W76–öäæDw&çD66W75Fò‚G7¤æÖR“°Ð —ÐÐ –VÇ6PÐ —&–çB&VB‚$†÷vWfW"Â–÷R†fRæòV÷FÆVgBâÆV6R6öçF7B7WW'f—6÷"Fòf—‚F†—2ãÆ'#â"“°Ð —ÐÐ –VÇ6PÐ —°Ð ’GF"ÓæW†V7WFR‚'WFFR&F6†V6²6WBw&öæt6öæd6öFT6÷VçBÒw&öæt6öæd6öFT6÷VçB²v†W&RW6W&æÖRÒ¦æÖR"ÂF4fÆG2“°Ð —&–çB&VB‚%w&öær6öFR"“°Ð —ÐÐ —ÐÐ —ÐÐ –VÇ6PÐ —&–çB&VB‚%w&öærW6W"æÖR÷"77v÷&B"“°Ð Ð§ÐÐ Ð¦gVæ7F–öâÆ—7E6W'fW$ÆöE7FG2‚Ð§°Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚“°Ð ’G7¥&÷w2ÒG"‡F‚‚$fW&vRÆöBW"Ö–çWFR"ÃB’’çG"‡F‚‚$ÆörF–ÖR"’çF‚‚#Ö–â"’çF‚‚#RÖ–â"’çF‚‚#Ö–â"’“°Ð Ð —v†–ÆR‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚'6VÆV7B¢g&öÒÆöFfr÷&FW"'’ÆöwF–ÖRFW62Æ–Ö—B#"ÂF4fÆG2’Ð ’G7¥&÷w2ãÒG"‡FB‡7V'7G"‚F4fWF6†VE²&ÆöwF–ÖR%ÒÃÃb’’çFB‚F4fWF6†VE²&Ö–ã%ÒÃÂvÆ–vãÒ'&–v‡B"r’çFB‚F4fWF6†VE²&Ö–ãR%ÒÃÂvÆ–vãÒ'&–v‡B"r’çFB‚F4fWF6†VE²&Ö–ã%ÒÃÂvÆ–vãÒ'&–v‡B"r’“°Ð Ð —&–çBƒ‚$ÆöBfW&vS¢"“°Ð Ð ’G7¤FW62Ò#Æ'#ãÆ'#ãÇåF†R6W'fW"ÆöBFVÆÇ2†÷rÖç’F6·2&Rv—F–ærFò&R&ö6W76VBâ6W'fW"ÆöBÆW72F†â—2æ÷&ÖÆÇ’6öç6–FW&VB66WF&ÆRãÂ÷ãÇåF†R26öÇVÖç2v—fRF†RÆöBfW&vRf÷"Æ7BÂRæBÖ–çWFW2&W7V7F—fVÇ’ãÂ÷ãÇåF†—26æ6†÷B—2F¶Vâ–ÖÖVF–FVÇ’gFW"F†R66W72—2WFFVBãÂ÷â#°Ð Ð ’òôÖ‚W"†÷W"Æ7B#B†÷W Ð ’GF"Óç7F×BÒåTÄÃ°Ð Ð ’G7¤Ö„Æ7C#F‚ÒG"‡F‚‚$Ö‚ÆöBW"†÷W""ÃB’’çG"‡F‚‚%F–ÖR"’çF‚‚#Ö–â"’çF‚‚#RÖ–â"’çF‚‚#Ö–â"’“°Ð ’G7¥5ÂÒ'6VÆV7BÆVgB†ÆöwF–ÖRÃ2’2ÆöwF–ÖRÂÖ‚†Ö–ã’2Ö–ãÂÖ‚†Ö–ãR’2Ö–ãRÂÖ‚†Ö–ã’2Ö–ãg&öÒÆöFfrv†W&RÆöwF–ÖRâDDUõ5T"„äõr‚’Â”åDU%dÂ#B†÷W"’w&÷W'’ÆVgB†ÆöwF–ÖRÃ2’÷&FW"'’ÆVgB†ÆöwF–ÖRÃ2’FW62#°Ð —v†–ÆR‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚G7¥5ÂÂF4fÆG2’Ð ’G7¤Ö„Æ7C#F‚ãÒG"‡FB‚F4fWF6†VE²&ÆöwF–ÖR%Ò’çFB‚F4fWF6†VE²&Ö–ã%ÒÃÂvÆ–vãÒ'&–v‡B"r’çFB‚F4fWF6†VE²&Ö–ãR%ÒÃÂvÆ–vãÒ'&–v‡B"r’çFB‚F4fWF6†VE²&Ö–ã%ÒÃÂvÆ–vãÒ'&–v‡B"r’“°Ð Ð ’GF"Óç7F×BÒåTÄÃ°Ð ’G7¤Ö„Æ7DÖöçF‚ÒG"‡F‚‚$Ö‚ÆöBW"ÖöçF‚"ÃB’’çG"‡F‚‚%F–ÖR"’çF‚‚#Ö–â"’çF‚‚#RÖ–â"’çF‚‚#Ö–â"’“°Ð ’G7¥5ÂÒ'6VÆV7BÆVgB†ÆöwF–ÖRÃ’2ÆöwF–ÖRÂÖ‚†Ö–ã’2Ö–ãÂÖ‚†Ö–ãR’2Ö–ãRÂÖ‚†Ö–ã’2Ö–ãg&öÒÆöFfrv†W&RÆöwF–ÖRâDDUõ5T"„äõr‚’Â”åDU%dÂÖöçF‚’w&÷W'’ÆVgB†ÆöwF–ÖRÃ’÷&FW"'’ÆVgB†ÆöwF–ÖRÃ’FW62#°Ð —v†–ÆR‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚G7¥5ÂÂF4fÆG2’Ð ’G7¤Ö„Æ7DÖöçF‚ãÒG"‡FB‚F4fWF6†VE²&ÆöwF–ÖR%Ò’çFB‚F4fWF6†VE²&Ö–ã%ÒÃÂvÆ–vãÒ'&–v‡B"r’çFB‚F4fWF6†VE²&Ö–ãR%ÒÃÂvÆ–vãÒ'&–v‡B"r’çFB‚F4fWF6†VE²&Ö–ã%ÒÃÂvÆ–vãÒ'&–v‡B"r’“°Ð Ð —&–çBF&ÆR‡G"‡FB‡F&ÆR‚G7¥&÷w2’çF&ÆR‚G7¤Ö„Æ7DÖöçF‚’ÃÂwv–GFƒÒ#cR"r’çFB‚G7¤FW62çF&ÆR‚G7¤Ö„Æ7C#F‚’ÃÂwfÆ–vãÒ'F÷"r’’“°Ð Ð§ÐÐ Ð¦gVæ7F–öâ&–çE'Vå6WGWæWGv÷&´Æ–æ²‚Ð§°Ð —&–çB‚%'Vâ&÷WF–æRF†B6WG2WæWGv÷&²‡–÷R6†÷VÆBFòF†—2gFW"6†æv–ærF†RæWGv÷&²6WGW’"Â&–æFW‚ç‡öcÖÆöw5÷6WGWæWGv÷&²"’â#Æ'#ãÆ'#â#°Ð§ÐÐ Ð Ð¦gVæ7F–öâÆ—7E6W'fW%7—6Æör‚Ð§°Ð ––b†—57WW%W6W"‚’Ð —°Ð —&–çB‚$6Æ–6²†W&RFò6VRF†R6W'fW"7—7FVÒÆör‡7—6Æör’"Â"ö6v’Ö&–â÷7—6Æör"ÂwF&vWCÒ&æWr"r’â#Æ'#ãÆ'#ääõDRF†—2v–ÆÂ÷Vâ–âæWrF"–â–÷W"'&÷w6W"â6Æ÷6R—BFòvWB&6²†W&Râ#°Ð —ÐÐ§ÐÐ Ð¦gVæ7F–öâ6†ævU7V'67&—F–öåG—R‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã°Ð Ð ’G7¥W6W"Ò&WVW7B‚&æÒ"“°Ð ’G7¤æWu7V%G—RÒ&WVW7B‚'7V'G—R"“°Ð Ð ’F5&ÒÒ'&’‚#¦æÖR"ÓâG7¥W6W"Â'7V'G—R"ÓâG7¤æWu7V%G—R“²òòÂ&FEV÷F#ÓâG7¥V÷F“°Ð ’GF"ÒæWr4F#°Ð ’GF"ÓæW†V7WFR‚'WFFR&F6†V6²4UB7V'67&—F–öåG—RÒ§7V'G—Rv†W&RW6W&æÖRÒ¦æÖS²"ÂF5&Ò“°Ð Ð —&–çB%7V'67&—F–öâG—R6†ævVBf÷"G7¥W6W"#°Ð§ÐÐ Ð Ð¦gVæ7F–öâW6W$w&÷W2‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã² ’òõ6†÷VÆB&W÷'B†6¶–ærâàÐ Ð ’GF"ÒæWr4F#°Ð ’G7¥&÷rÒ"#°Ð ’F4fÆG2Ò'&’‚“°Ð —v†–ÆR‚F5&V2ÒGF"ÓæfWF6„æW‡B‚'6VÆV7Bw&÷WæÖRÂ&–v‡B†FW67&—F–öâÃ3’2FW67&—F–öâg&öÒW6W&w&÷W÷&FW"'’w&÷WæÖR"ÂF4fÆG2’Ð —°Ð ’G7¥&÷rãÒG"‡FB†‚F5&V5²&w&÷WæÖR%ÒÂ&–æFW‚ç‡öc×W6W'5öw&÷WfæÓÒ"âF5&V5²&w&÷WæÖR%Ò’’çFB‚F5&V5²&FW67&—F–öâ%Ò’“°Ð —ÐÐ Ð —&–çBF&ÆR‚G7¥&÷r“°Ð Ð —&–çB#Æ'#ãÆ'#â"æ‚$FBw&÷W"Â&–æFW‚ç‡öc×W6W'5öFFw&÷W"“°Ð§ÐÐ Ð¦gVæ7F–öâFEW6W$w&÷W‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã² ’òõ6†÷VÆB&W÷'B†6¶–ærâàÐ Ð ’FæÖRÒ&WVW7B‚&æÖR"“°Ð ’G7¤FW62Ò&WVW7B‚&6öÖÖVçB"“°Ð Ð ––b†—76WB‚Eõõ5E²'7V&Ö—B%Ò’Ð —°Ð ––b‚&VuöÖF6‚‚rõâ…Çr¢’BòrÂFæÖRÂFÖF6†W2Â$Tuôôde4UEô4EU$R’Ð —°Ð —&–çB&VB‚$öæÇ’ÇçVÖW&–26†&7FW'2ÇW2ò&RÆÆ÷vVB–âw&÷WæÖR"“°Ð —ÐÐ –VÇ6PÐ —°Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦æÖR#ÓâFæÖR“°Ð ––b‚F4fWF6†VBÒGF"ÓæfWF6„æW‡B‚'6VÆV7Bw&÷WæÖRg&öÒW6W&w&÷Wv†W&Rw&÷WæÖRÒ¦æÖR"ÂF4fÆG2’Ð —°Ð —&–çB%F†—2w&÷W—2Ç&VG’&Vv—7FW&VB#°Ð —ÐÐ –VÇ6PÐ —°Ð ’F4fÆG2Ò'&•öÖW&vR‚F4fÆG2Æ'&’‚#¦FW62#ÓâG7¤FW62Â#§W'÷6R#Óç&WVW7B‚'W'÷6R"’’“°Ð ’GF"ÓæW†V7WFR‚&–ç6W'B–çFòW6W&w&÷W†w&÷WæÖRÂFW67&—F–öâÂFVfVÇGW'÷6R’fÇVW2ƒ¦æÖRÂ¦FW62Â§W'÷6R’"ÂF4fÆG2“°Ð Ð —&–çB#Æ#äæWrw&÷W6fVBÂö#ãÆ'#ãÆ'#â#°Ð Ð ’òõ6fRF†—2W'÷6R6VÆV7F–öâ2FVfVÇBâââàÐ ’F4fÆG2Ò'&’‚#§W'÷6R#Óâ&WVW7B‚'W'÷6R"’“°Ð ’GF"ÓæW†V7WFR‚'WFFR†÷G7÷E6WGW6WBFVfVÇGW'÷6RÒ§W'÷6R"ÂF4fÆG2“°Ð Ð —W6W$w&÷W2‚“°Ð —&WGW&ã°Ð —ÐÐ —ÐÐ —ÐÐ Ð ’F56WGWÒvWE6WGW‚“°Ð Ð ’G7¥&÷w2ÒG"‡FB‚$w&÷WæÖR"’çFB‚sÆ–çWBæÖSÒ&æÖR"fÇVSÒ"râFæÖRâr#âr’’àÐ —G"‡FB‚tFW67&—F–öã¢râG7¤FW62â#Â÷FW‡F&Vâ"Ã"’’àÐ —G"‡FB‚sÇFW‡F&VæÖSÒ&6öÖÖVçB"&÷w3Ò#R"6öÇ3Ò#c#ârâG7¤FW62â#Â÷FW‡F&Vâ"Ã"’’àÐ —G"‡FB‚%W'÷6R"’çFB†vWDw&÷W6×W'÷6TG&÷‚F56WGW²&FVfVÇGW'÷6R%Ò’’“°Ð ’G7¥&÷w2ãÒG"‡FB‚sÆ'WGFöâæÖSÒ'7V&Ö—B"G—SÒ'7V&Ö—B#å7V&Ö—CÂö'WGFöãârÃ"’“°Ð Ð —&–çBsÆf÷&Ò7F–öãÒ&–æFW‚ç‡öc×W6W'5öFFw&÷W"ÖWF†öCÒ'÷7B#ârçF&ÆR‚G7¥&÷w2’âsÂöf÷&Óâs°Ð Ð§ÐÐ Ð¦gVæ7F–öâ6†÷uW6W$w&÷W‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã² ’òõ6†÷VÆB&W÷'B†6¶–ærâàÐ Ð ’ò÷&–çB$„U$RäõsÆ'#â#°Ð ’GF"ÒæWr4F#°Ð ’G7¤æÖRÒ&WVW7B‚&æÒ"“°Ð ’F4fÆG2Ò'&’‚#¦æÖR#ÓâG7¤æÖR“°Ð ––b‚F5&V2ÒGF"ÓæfWF6„æW‡B‚'6VÆV7Bw&÷WæÖRÂFW67&—F–öâg&öÒW6W&w&÷Wv†W&Rw&÷WæÖRÒ¦æÖR"ÂF4fÆG2’Ð —°Ð —&–çB$w&÷Wæ÷Bf÷VæB#°Ð —&WGW&ã°Ð Ð —ÐÐ Ð ’G7¥&÷w2ÒG"‡FB‚%W6W"w&÷W–æf÷&ÖF–öã¢"Ã"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$æÖS¢"’çFB‚F5&V5²&w&÷WæÖR%Ò’’àÐ —G"‡FB‚$FW67&—F–öã¢"’çFB‚F5&V5²&FW67&—F–öâ%Ò’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚$6×–vç2"Ã"’“°Ð Ð ’G6×F"ÒæWr4F#°Ð ’G7¤6×&÷w2Ò"#°Ð —v†–ÆR‚F5&V2ÒG6×F"ÓæfWF6„æW‡B‚'6VÆV7B6×–væ–BÂ6×–æFW67&—F–öâÂ7&VFWF–ÖRÂ6×–æFW67&—F–öâÂW'÷6RÂW6W&æÖW&Vf—‚Âv—fT†÷W'4gFW$Æöv–âÂv—fTÔ"Â&–6RÂ6÷VçBg&öÒw&÷W6×–vâv†W&Rw&÷WæÖRÒ¦æÖR"ÂF4fÆG2’Ð —°Ð ’G7¤6×&÷w2ãÒG"‡FB†‚F5&V5²&7&VFWF–ÖR%ÒÂ&–æFW‚ç‡öc×W6W'5÷6†÷v6×f–CÒ"âF5&V5²&6×–væ–B%Ò’’çFB‚F5&V5²&6×–æFW67&—F–öâ%Ò’çFB‚F5&V5²'W'÷6R%Ò’çFB‚F5&V5²'W6W&æÖW&Vf—‚%Ò’çFB‚F5&V5²&v—fT†÷W'4gFW$Æöv–â%Ò’çFB‚F5&V5²&v—fTÔ"%Ò’çFB‚F5&V5²'&–6R%Ò’çFB‚F5&V5²&6÷VçB%Ò’“°Ð —ÐÐ Ð ’G7¥&÷w2ãÒG"‡FB‡F&ÆR‚G7¤6×&÷w2’Ã"’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB†‚$FB6×–vâ"Â&–æFW‚ç‡öc×W6W'5öFF6×fæÓÒ"âG7¤æÖR’Ã"’“°Ð —&–çBF&ÆR‚G7¥&÷w2“°Ð Ð ’òôÆ—7Bw&÷WÖVÖ&W'0Ð ’GW6W'4F"ÒæWr4F#°Ð ’G7¥&÷w2Ò"#°Ð —v†–ÆR‚F5&V2ÒGW6W'4F"ÓæfWF6„æW‡B‚'6VÆV7B"çW6W&æÖRÂÖ'V÷FÂÖ'W6vRÂW‡—'—F–ÖRg&öÒ&GW6W&w&÷Wr¦ö–â&F6†V6²"öâ"çW6W&æÖRÒrçW6W&æÖRv†W&Rw&÷WæÖRÒ¦æÖR"ÂF4fÆG2’Ð —°Ð ’G7¥&÷w2ãÒG"‡FB‚F5&V5²'W6W&æÖR%Ò’çFB‚F5&V5²&Ö'V÷F%Ò’çFB‚F5&V5²&Ö'W6vR%Ò’çFB‚F5&V5²&W‡—'—F–ÖR%Ò’“°Ð —ÐÐ Ð ––b‚7G&ÆVâ‚G7¥&÷w2’Ð ’G7¥&÷w2ÒG"‡FB‚$æòW6W'2–âw&÷W"Ã"’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB†‚$6Æ–6²†W&RFòFB÷"&VÖ÷fRW6W'2g&öÒw&÷W"Â&–æFW‚ç‡öc×W6W'5ö6†ævVw'W6W'2fæÓÒG7¤æÖR"’Ã"’“°Ð Ð —&–çBF&ÆR‚G7¥&÷w2“°Ð§ÐÐ Ð¦gVæ7F–öâvWDw&÷W6×W'÷6T'&’‚Ð§°Ð —&WGW&â'&’‚vw&÷WÖVÖ&W'2sÓâ$6×–vâF&vWF–ærW†—7F–ærw&÷WÖVÖ&W'2"ÀÐ ’vvVæW&FWFV×W6W'2rÓâ$vVæW&FRæWrW6W"æÖW2v—F‚66W72"“°Ð§ÐÐ Ð¦gVæ7F–öâvWDw&÷W6×W'÷6TG&÷‚G7¤FVfVÇBÐ§°Ð ’F4'&’ÒvWDw&÷W6×W'÷6T'&’‚“°Ð Ð ’G7¥7V$G&÷Æ—7BÒsÇ6VÆV7BæÖSÒ'W'÷6R#âs°Ð Ð –f÷&V6‚‚F4'&’2G7¤¶W’ÓâG7¥fÇVRÐ —°Ð ’G7¥7V$G&÷Æ—7BãÒsÆ÷F–öâfÇVSÒ"râG7¤¶W’âr"râ‚G7¤¶W’ÓÒG7¤FVfVÇBò'6VÆV7FVB#¢""’âsârâG7¥fÇVRâsÂö÷F–öãâs°Ð —ÐÐ ’G7¥7V$G&÷Æ—7BãÒ#Â÷6VÆV7Câ#°Ð —&WGW&âG7¥7V$G&÷Æ—7C°Ð§ÐÐ Ð¦gVæ7F–öâvWDw&÷W6×W'÷6UFW‡B‚G7¥W'÷6RÐ§°Ð ’F4'&’ÒvWDw&÷W6×W'÷6T'&’‚“°Ð Ð –f÷&V6‚‚F4'&’2G7¤¶W’ÓâG7¥fÇVRÐ —°Ð ––b‚G7¤¶W’ÓÒG7¥W'÷6RÐ —&WGW&âG7¥fÇVS°Ð —ÐÐ —&WGW&â"#°Ð§ÐÐ Ð Ð¦gVæ7F–öâFEW6W$w&÷W6×‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã² ’òõ6†÷VÆB&W÷'B†6¶–ærâàÐ Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦æÖR#Óç&WVW7B‚&æÒ"’“°Ð ––b‚F5&V2ÒGF"ÓæfWF6„æW‡B‚'6VÆV7Bw&÷WæÖRÂFW67&—F–öâÂFVfVÇGW'÷6Rg&öÒW6W&w&÷Wv†W&Rw&÷WæÖRÒ¦æÖR"ÂF4fÆG2’Ð —°Ð —&–çB$w&÷Wæ÷Bf÷VæB#°Ð —&WGW&ã°Ð Ð —ÐÐ Ð ––b†—76WB‚Eõõ5E²'7V&Ö—B%Ò’Ð —°Ð —&–çB%6†÷VÆB6fRæWr6×–vââââ#°Ð Ð ––b‡&WVW7B‚'W'÷6R"’ÓÒ&vVæW&FWFV×W6W'2"Ð —°Ð ’F4fÆG2Ò'&’‚#¦w&÷W#Óç&WVW7B‚&æÒ"’Â#¦FW62#Óç&WVW7B‚&6öÖÖVçB"’Â#§W'÷6R#Óç&WVW7B‚'W'÷6R"’ÀÐ ’#§&Vf—‚#Óç&WVW7B‚'&Vf—‚"’Â#§&æFöÒ#Óç&WVW7B‚'&æFöÒ"’Â Ð ’#¦†÷W'2#Óç&WVW7B‚&†÷W'2"’ÀÐ ’#§V÷F#Óç&WVW7B‚'V÷F"’ÀÐ ’#¦öfg6WB#Óç&WVW7B‚&öfg6WB"’ÀÐ Ð ’#¦6÷VçB#Óç&WVW7B‚&6÷VçB"’ÀÐ ’#§&–6R#Óç&WVW7B‚'&–6R"’ÀÐ ’#§&–6V–æfò#Óç&WVW7B‚'&–6V–æfò"’ÀÐ ’“°Ð Ð —&–çB'7V66W76—fS¢"â†—76WB‚Eõõ5E²'7V66W76—fR%Ò“ò&"sr#¢&"sr"’â#Æ'#â#°Ð Ð ’G7¥7V66W76—fRÒ†—76WB‚Eõõ5E²'7V66W76—fR%Ò“ò&"sr#¢&"sr"“°Ð ’G7¤çVÖ&W'2Ò†—76WB‚Eõõ5E²&çVÖ&W'2%Ò“ò&"sr#¢&"sr"“°Ð ’G7¥5ÂÒ&–ç6W'B–çFòw&÷W6×–vâ†w&÷WæÖRÂ6×–æFW67&—F–öâÇW'÷6RÂW6W&æÖW&Vf—‚Â&æFöÖ6†'2Â7V66W76—fRÂçVÖ&W'6öæÇ’Â&–çE7F'Döfg6WBÂv—fT†÷W'4gFW$Æöv–âÂv—fTÔ"Â6÷VçBÂ&–6RÂ&–6V–æfò’ Ð —fÇVW2ƒ¦w&÷WÃ¦FW62Â§W'÷6RÂ§&Vf—‚Â§&æFöÒÂG7¥7V66W76—fRÂG7¤çVÖ&W'2Â¦öfg6WBÂ¦†÷W'2Â§V÷FÂ¦6÷VçBÂ§&–6RÂ§&–6V–æfò’#°Ð —ÐÐ –VÇ6PÐ —°Ð ’F4fÆG2Ò'&’‚#¦w&÷W#Óç&WVW7B‚&æÒ"’Â#¦FW62#Óç&WVW7B‚&6öÖÖVçB"’Â#§W'÷6R#Óç&WVW7B‚'W'÷6R"’ÀÐ ’#¦†÷W'2#Óç&WVW7B‚&†÷W'2"’ÀÐ ’#§V÷F#Óç&WVW7B‚'V÷F"’ÀÐ ’#¦öfg6WB#Óç&WVW7B‚&öfg6WB"’ÀÐ ’#§&–6R#Óç&WVW7B‚'&–6R"’ÀÐ ’#§&–6V–æfò#Óç&WVW7B‚'&–6V–æfò"’ÀÐ ’“°Ð Ð —&–çB'7V66W76—fS¢"â†—76WB‚Eõõ5E²'7V66W76—fR%Ò“ò&"sr#¢&"sr"’â#Æ'#â#°Ð Ð ’G7¥7V66W76—fRÒ†—76WB‚Eõõ5E²'7V66W76—fR%Ò“ò&"sr#¢&"sr"“°Ð ’G7¤çVÖ&W'2Ò†—76WB‚Eõõ5E²&çVÖ&W'2%Ò“ò&"sr#¢&"sr"“°Ð ’G7¥5ÂÒ&–ç6W'B–çFòw&÷W6×–vâ†w&÷WæÖRÂ6×–æFW67&—F–öâÇW'÷6RÂ&–çE7F'Döfg6WBÂv—fT†÷W'4gFW$Æöv–âÂv—fTÔ"Â&–6RÂ&–6V–æfòÂW6W&æÖW&Vf—‚’ Ð —fÇVW2ƒ¦w&÷WÃ¦FW62Â§W'÷6RÂ¦†÷W'2Â¦öfg6WBÂ§V÷FÂ§&–6RÂ§&–6V–æfòÂrr’#°Ð —ÐÐ Ð ’GF"ÒæWr4F#°Ð ’GF"ÓæW†V7WFR‚G7¥5ÂÂF4fÆG2“°Ð Ð —6†÷t6×–vâ†Æ7D–ç6W'D–B‚’“°Ð —&WGW&ã°Ð —ÐÐ Ð ’òòF56WGWÒvWE6WGW‚“°Ð Ð ’G7¤FW62Ò"#°Ð Ð ’G7¥&÷w2ÒG"‡FB‚%&Vv—7FW"æWrW6W"w&÷W6×–vã¢"Ã2’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$w&÷WæÖS¢"’çFB†‚F5&V5²&w&÷WæÖR%ÒÂ&–æFW‚ç‡öc×W6W'5öw&÷WfæÓÒ"ç&WVW7B‚&æÒ"’’Ã"’’àÐ —G"‡FB‚$w&÷WFW67&—F–öã¢"’çFB‚F5&V5²&FW67&—F–öâ%ÒÃ"’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚#Æ'#ä6×–vâFW67&—F–öâ"Ã2’’àÐ —G"‡FB‚sÇFW‡F&VæÖSÒ&6öÖÖVçB"&÷w3Ò#R"6öÇ3Ò#c#ârâG7¤FW62â#Â÷FW‡F&Vâ"Ã2’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚%W'÷6R"’çFB†vWDw&÷W6×W'÷6UFW‡B‚F5&V5²&FVfVÇGW'÷6R%Ò’âsÆ–çWBG—SÒ&†–FFVâ"æÖSÒ'W'÷6R"fÇVSÒ"râF5&V5²&FVfVÇGW'÷6R%Òâr"rÃ"’“°’òö6F`Ð Ð ––b‚F5&V5²&FVfVÇGW'÷6R%ÒÓÒ&vVæW&FWFV×W6W'2"Ð —°Ð ’G7¥&÷w2ãÒG"‡FB‚%&Vf—‚"’çFB‚sÆ–çWBæÖSÒ'&Vf—‚"6—¦SÒ#2#âr’çFB‚%7F'BÆÂvVæW&FVBW6W&æÖW2v—F‚F†—2&Vf—‚"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%&æFöÖ6†'2"’çFB‚sÆ–çWBæÖSÒ'&æFöÒ"fÇVSÒ#2"6—¦SÒ#"#âr’çFB‚$†÷rÖç’&æFöÒ6†&7FW'2FòFB"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%7V66W76—fR"’çFB‚sÆ–çWBæÖSÒ'7V66W76—fR"G—SÒ&6†V6¶&÷‚#âr’çFB‚$çVÖ&W"æWrW6W'27V66W76—fVÇ’†gFW"F†R&Vf—‚’"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$çVÖ&W'2öæÇ’"’çFB‚sÆ–çWBæÖSÒ&çVÖ&W'2"G—SÒ&6†V6¶&÷‚#âr’çFB‚$çVÖ&W'2öæÇ’âÆVfRVæ6†V6¶VBFòW6RÇ6òÕ¢æB×¢"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$6÷VçB"’çFB‚sÆ–çWBæÖSÒ&6÷VçB"fÇVSÒ##"6—¦SÒ#"#âr’çFB‚$çVÖ&W"öbæWrW6W"æÖW2FòvVæW&FR"’“°Ð —ÐÐ Ð ’G7¥&÷w2ãÒG"‡FB‚$†÷W'266W72"’çFB‚sÆ–çWBæÖSÒ&†÷W'2"fÇVSÒ#C‚"6—¦SÒ#"#âr’çFB‚$†÷rÖç’†÷W'2Fòv—fRgFW"&Vv—7G&F–öâ‡VæÆW72V÷FW†6VVFVB’"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%V÷F"’çFB‚sÆ–çWBæÖSÒ'V÷F"fÇVSÒ#"6—¦SÒ#"#âr’çFB‚%V÷F†–âÔ"’Fòv—fRVæÆW72W‡—&VBâ–÷RÖ’öÖ—BV÷F÷"†÷W'2â"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%&–çBöfg6WB"’çFB‚sÆ–çWBæÖSÒ&öfg6WB"fÇVSÒ#"6—¦SÒ#"#âr’çFB‚%v†Vâ&–çF–ærÂ7F'BBF†—2çVÖ&W"†f÷"&–çF–ær6WfW&ÂvW2’"’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚%&–6R"’çFB‚sÆ–çWBæÖSÒ'&–6R"fÇVSÒ#"6—¦SÒ#"#âr’çFB‚%&–6RW"W6W&æÖR†f÷"&–çF–ær’"’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%&–6R–æfò"’çFB‚sÆ–çWBæÖSÒ'&–6V–æfò"fÇVSÒ'W6ò"6—¦SÒ#"#âr’çFB‚%v–ÆÂ&R&–çFVBgFW"F†R&–6Râ&–çFVBgFW"F†R&–6RVæÆW72&–6R—2'BöbF†RFW‡B"’“°Ð Ð Ð ’G7¥&÷w2ãÒG"‡FB‚sÆ'WGFöâæÖSÒ'7V&Ö—B"G—SÒ'7V&Ö—B#å7V&Ö—CÂö'WGFöãârÃ2’“°Ð Ð —&–çBsÆf÷&Ò7F–öãÒ&–æFW‚ç‡öc×W6W'5öFF6×fæÓÒrç&WVW7B‚&æÒ"’âr"ÖWF†öCÒ'÷7B#ârçF&ÆR‚G7¥&÷w2’âsÂöf÷&Óâs°Ð§ÐÐ Ð¦gVæ7F–öâ6†÷t6×–vâ‚Fä6×–vä–CÓÐ§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã² ’òõ6†÷VÆB&W÷'B†6¶–ærâàÐ Ð ––b‚Fä6×–vä–BÐ ’Fä6×–vä–BÒ&WVW7B‚&–B"“°Ð Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦–B#ÓâFä6×–vä–B“°Ð ––b‚F5&V2ÒGF"ÓæfWF6„æW‡B‚'6VÆV7Bræw&÷WæÖRÂÆVgB†FW67&—F–öâÃ3’2FW67&—F–öâÂÆVgB†6×–æFW67&—F–öâÃ3’26×–æFW67&—F–öâÂW'÷6RÂW6W&æÖW&Vf—‚Â&æFöÖ6†'2Âv—fT†÷W'4gFW$Æöv–âÂv—fTÔ"Â7&VFWF–ÖRÂ6÷VçBÂ&–6RÂ&–6V–æfòg&öÒW6W&w&÷Wr¦ö–âw&÷W6×–vâ2öâ2æw&÷WæÖRÒræw&÷WæÖRv†W&R6×–væ–BÒ¦–B"ÂF4fÆG2’Ð —°Ð —&–çB$6×–vâæ÷Bf÷VæB#°Ð —&WGW&ã°Ð Ð —ÐÐ Ð ’G7¥&÷w2ÒG"‡FB‚$w&÷W¢"’çFB†‚F5&V5²&w&÷WæÖR%ÒÂ&–æFW‚ç‡öc×W6W'5öw&÷WfæÓÒ"âF5&V5²&w&÷WæÖR%Ò’’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$FW67&—F–öã¢"’çFB‚F5&V5²&FW67&—F–öâ%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$6×–vã¢"’çFB‚F5&V5²&6×–æFW67&—F–öâ%Ò’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚%W'÷6S¢"’çFB‚F5&V5²'W'÷6R%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%&Vf—ƒ¢"’çFB‚F5&V5²'W6W&æÖW&Vf—‚%Ò’“°Ð ’òòG7¥&÷w2ãÒG"‡FB‚#¢"’çFB‚F5&V5²'&æFöÖ6†'2%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$†÷W'3¢"’çFB‚F5&V5²&v—fT†÷W'4gFW$Æöv–â%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$Ô#¢"’çFB‚F5&V5²&v—fTÔ"%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$7&VFVC¢"’çFB‡7V'7G"‚F5&V5²&7&VFWF–ÖR%ÒÃÃb’’“°Ð ’G7¥&÷w2ãÒG"‡FB‚$6÷VçC¢"’çFB‚F5&V5²&6÷VçB%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%&–6S¢"’çFB‚F5&V5²'&–6R%Ò’“°Ð ’G7¥&÷w2ãÒG"‡FB‚%&–6R–æfó¢"’çFB‚F5&V5²'&–6V–æfò%Ò’“°Ð Ð ––b‚EôtUE²&b%ÒÓÒ'W6W'5öw&çD6×V÷F"Ð —°Ð Ð ––b‚—76WB‚EôtUE²&6öæf—&ÖVB%Ò’Ð —°Ð —&–çB‚%ÆV6R6öæf—&ÒF†B–÷RvçBFòw&çBV÷F÷"–æ7&V6RW‡—'’FFR"Â&–æFW‚ç‡öc×W6W'5öw&çD6×V÷Ff6öæf—&ÖVCÓf–CÒ"âFä6×–vä–B“°Ð —&–çBF&ÆR‚G7¥&÷w2“°Ð —ÐÐ –VÇ6PÐ —°Ð ’G7¥&÷w2ãÒG"‡FB‡&VB‚%6†÷VÆBw&çBââââ"’Ã"’“°Ð Ð ––b‚F5&V5²&v—fTÔ"%Ò³Ð —°Ð ––b‚F5&V5²&v—fT†÷W'4gFW$Æöv–â%Ò³Ð —°Ð ’G7¥7V'67&—F–öåG—RÒ&Æ–Ö—FVB#°Ð —ÐÐ –VÇ6PÐ ’G7¥7V'67&—F–öåG—RÒ'V÷F#°Ð —ÐÐ –VÇ6PÐ ’G7¥7V'67&—F–öåG—RÒ&W‡—'’#°Ð Ð Ð ’G66äF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦w&÷W"ÓâF5&V5²&w&÷WæÖR%Ò“°Ð ’G7¥W6W%&÷w2ÒG"‡F‚‚$7W'&VçB7FGW3¢"ÃBÂvÆ–vãÒ&6VçFW""r’ÇF‚‚"fæ'7²"’’çG"‡F‚‚%W6W&æÖR"’çF‚‚%V÷F"’çF‚‚%W6VB"’çF‚‚$W‡—&W2"’çF‚‚$w&çFVB"’“°Ð —v†–ÆR‚F4w'ÖVÒÒG66äF"ÓæfWF6„æW‡B‚'6VÆV7BrçW6W&æÖRÂÖ'V÷FÂÖ'W6vRÂW‡—'—F–ÖRÂv—fT†÷W'4gFW$Æöv–âg&öÒ&GW6W&w&÷Wr¦ö–â&F6†V6²"öâ"çW6W&æÖRÒrçW6W&æÖRv†W&Rw&÷WæÖRÒ¦w&÷W"ÂF4fÆG2’Ð —°Ð ’G7¥7FGW5G‡BÒG7¥7V'67&—F–öåG—Râ#¢#°Ð ’F4fÆG2Ò'&’‚#§W6W""ÓâF4w'ÖVÕ²'W6W&æÖR%Ò“°Ð ’G7¤fÆG2Ò"#°Ð —7v—F6‚‚G7¥7V'67&—F–öåG—RÐ —°Ð –66R&Æ–Ö—FVB# Ð ’F4fÆG2Ò'&•öÖW&vR‚F4fÆG2Â'&’‚#§V÷F#ÓâF5&V5²&v—fTÔ"%Ò²F4w'ÖVÕ²&Ö'V÷F%Ò³Â#¦†÷W'2"ÓâF5&V5²&v—fT†÷W'4gFW$Æöv–â%Ò²F4w'ÖVÕ²&v—fT†÷W'4gFW$Æöv–â%Ò³’“°Ð ’G7¤fÆG2Ò&Ö'V÷FÒ§V÷FÂv—fT†÷W'4gFW$Æöv–âÒ¦†÷W'2#°Ð ’G7¥7FGW5G‡BãÒ%V÷F¢"âF4fÆG5²#§V÷F%Òâ"Â†÷W'3¢"âF4fÆG5²#¦†÷W'2%Ó°Ð –'&V³°Ð –66R'V÷F# Ð ’F4fÆG2Ò'&•öÖW&vR‚F4fÆG2Â'&’‚#§V÷F#ÓâF5&V5²&v—fTÔ"%Ò²F4w'ÖVÕ²&Ö'V÷F%Ò³’“°Ð ’G7¤fÆG2Ò&Ö'V÷FÒ§V÷F#°Ð ’G7¥7FGW5G‡BãÒ%V÷F¢"âF4fÆG5²#§V÷F%Ó°Ð –'&V³°Ð –66R&W‡—'’# Ð ’F4fÆG2Ò'&•öÖW&vR‚F4fÆG2Â'&’‚#¦†÷W'2"ÓâF5&V5²&v—fT†÷W'4gFW$Æöv–â%Ò²F4w'ÖVÕ²&v—fT†÷W'4gFW$Æöv–â%Ò³’“°Ð ’G7¤fÆG2Ò&v—fT†÷W'4gFW$Æöv–âÒ¦†÷W'2#°Ð ’G7¥7FGW5G‡BãÒ$†÷W'3¢"âF4fÆG5²#¦†÷W'2%Ó°Ð –'&V³°Ð –FVfVÇB¢ Ð ’G7¥7FGW5G‡BãÒ"”ådÄ”B5T%45$•D”ôâE•R#°Ð —ÐÐ Ð Ð ’GF"ÓæW†V7WFR‚'WFFR&F6†V6²6WBG7¤fÆG2v†W&RW6W&æÖRÒ§W6W""ÂF4fÆG2“°Ð Ð ’G7¥W6W%&÷w2ãÒG"‡FB‚F4w'ÖVÕ²'W6W&æÖR%Ò’çFB‚F4w'ÖVÕ²&Ö'V÷F%Ò’çFB‚F4w'ÖVÕ²&Ö'W6vR%Ò’çFB‚F4w'ÖVÕ²&W‡—'—F–ÖR%Ò’çFB‚G7¥7FGW5G‡B’“°Ð —ÐÐ ’G7¥&÷w2ãÒG"‡FB‡F&ÆR‚G7¥W6W%&÷w2’Ã"’“°Ð —&–çBF&ÆR‚G7¥&÷w2“°Ð —ÐÐ —&WGW&ã°Ð —ÐÐ Ð Ð ’F5W6W$F"ÒæWr4F#°Ð Ð ’Fä6÷VçBÒ°Ð ’G7¥W6W%&÷w2ÒG"‡F‚‚%W6W&æÖR"’çF‚‚%V÷F"’çF‚‚%W6VB"’çF‚‚$W‡—&W2"’“°Ð —v†–ÆR‚F4ÖVÖ&W"ÒF5W6W$F"ÓæfWF6„æW‡B‚'6VÆV7BW6W&æÖRÂÖ'V÷FÂ&÷VæB†Ö'W6vRÃ’2Ö'W6vRÂW‡—'—F–ÖRg&öÒ&F6†V6²v†W&R6×–væ–BÒ¦–B÷&FW"'’W6W&æÖR"ÂF4fÆG2’Ð —°Ð ’Fä6÷VçB²³°Ð ’G7¥W6W%&÷w2ãÒG"‡FB‚F4ÖVÖ&W%²'W6W&æÖR%Ò’çFB‚F4ÖVÖ&W%²&Ö'V÷F%Ò’çFB‚F4ÖVÖ&W%²&Ö'W6vR%Ò’çFB‡7V'7G"‚F4ÖVÖ&W%²&W‡—'—F–ÖR%ÒÃÃb’’“°Ð —ÐÐ Ð ––b‚Fä6÷VçBÐ —°Ð ’G7¥&÷w2ãÒG"‡FB‡F&ÆR‚G7¥W6W%&÷w2’Ã"’“°Ð Ð ’G7¥&÷w2ãÒG"‡FB†‚%&–çBW6W&æÖW2÷77v÷&B"Â&–æFW‚ç‡öc×W6W'5÷&–çFÆ&VÇ2f–CÒ"âFä6×–vä–B’Ã"’“°Ð ’òòG7¥&÷w2ãÒG"‡FB‚""Ã"’“°Ð —ÐÐ –VÇ6PÐ —°Ð ––b‚F5&V5²'W'÷6R%ÒÓÒ&vVæW&FWFV×W6W'2"Ð ’G7¥&÷w2ãÒG"‡FB‡&VB‚$æòW6W"æÖW2vVæW&FVB–WBââ"’â""æ‚$6Æ–6²†W&RFòvVæW&FRæ÷r"Â&–æFW‚ç‡öc×W6W'5övVæ6×W6W'2f–CÒ"âFä6×–vä–B’Ã"’“°Ð –VÇ6PÐ —°Ð ’F4fÆG2Ò'&’‚#¦w&÷W"ÓâF5&V5²&w&÷WæÖR%Ò“°Ð ’Fä6÷VçBÒ4F#£¦vWE7G&–ær‚'6VÆV7B6÷VçB‡W6W&æÖR’g&öÒ&GW6W&w&÷Wv†W&Rw&÷WæÖRÒ¦w&÷W"ÂF4fÆG2“°Ð Ð ––b‚Fä6÷VçBÐ —°Ð ’G7¥&÷w2ãÒG"‡FB‚%F†—2w&÷W†2Fä6÷VçBÖVÖ&W'2â"æ‚$w&çBV÷F÷"–æ7&V6RW‡—'’FFR"Â&–æFW‚ç‡öc×W6W'5öw&çD6×V÷Ff–CÒ"âFä6×–vä–B’Ã"’“°Ð —ÐÐ –VÇ6PÐ ’G7¥&÷w2ãÒG"‡FB‡&VB‚$æòW6W"æÖW26VÆV7FVB–WBââæBgVæ7F–öâf÷"Fö–ær6ò—2æ÷B–WB–×ÆVÖVçFVB‡F†—26×–vâ—2Ö&¶VBFòF&vWBW†—7F–ærw&÷WÖVÖ&W'2’"’Ã"’“°Ð —ÐÐ —ÐÐ Ð —&–çBF&ÆR‚G7¥&÷w2“°Ð§ÐÐ Ð¦gVæ7F–öâvVä6×W6W'2‚Ð§°Ð ––b‚—57WW%W6W"‚’Ð —&WGW&ã² ’òõ6†÷VÆB&W÷'B†6¶–ærâàÐ Ð ’GF"ÒæWr4F#°Ð ’Fä6×–BÒ&WVW7B‚&–B"“°Ð ’F4fÆG2Ò'&’‚#¦–B#ÓâFä6×–B“°Ð ––b‚F5&V2ÒGF"ÓæfWF6„æW‡B‚'6VÆV7Bw&÷WæÖRÂ7&VFWF–ÖRÂ6×–æFW67&—F–öâÂW'÷6RÂW6W&æÖW&Vf—‚Â&æFöÖ6†'2Â45B‡7V66W76—fR2Tå4”täTB’27V66W76—fRÂçVÖ&W'6öæÇ’Âv—fT†÷W'4gFW$Æöv–âÂv—fTÔ"Â6÷VçBg&öÒw&÷W6×–vâv†W&R6×–væ–BÒ¦–B"ÂF4fÆG2’Ð —°Ð —&–çB$6×–vâæ÷Bf÷VæB#°Ð —&WGW&ã°Ð —ÐÐ Ð ’Fä6÷VçBÒ4F#£¦vWE7G&–ær‚'6VÆV7B6÷VçB‡W6W&æÖR’2W6W&6÷VçBg&öÒ&F6†V6²v†W&R6×–væ–BÒ¦–B"ÂF4fÆG2“°Ð Ð ––b‚Fä6÷VçBÐ —°Ð —&–çB&VB‚"Fä6÷VçBW6W'2&RÇ&VG’&Vv—7FW&VBf÷"F†—26×–vââ&÷'F–ær"“°Ð —&WGW&ã°Ð —ÐÐ Ð ’Få&æFöÔ6†'2ÒF5&V5²'&æFöÖ6†'2%Ò³°Ð Ð ––b‚Få&æFöÔ6†'2³Ð —°Ð —&–çB&VB‚$çVÖ&W"öb&æFöÒ6†'2×W7B&RÆ&vW"F†â¦W&òââ&÷'F–ærâ"“°Ð —&WGW&ã°Ð —ÐÐ Ð ’Fä6÷VçBÒF5&V5²&6÷VçB%Ó°Ð ’G7¥&Vf—‚ÒF5&V5²'W6W&æÖW&Vf—‚%Ó°Ð ’Fäv—fT†÷W'2ÒF5&V5²&v—fT†÷W'4gFW$Æöv–â%Ò³°Ð ’Fäv—fUV÷FÒF5&V5²&v—fTÔ"%Ò³°Ð Ð ’G7¥&÷w2Ò"#°Ð Ð Ð –f÷"‚FãÓ²FãÂFä6÷VçC²Fâ²²Ð —°Ð ’G7¥W6W"ÒG7¥&Vf—‚ç&æFöÕ÷7G"‚Få&æFöÔ6†'2“°Ð ’G7¥72Ò&æFöÕ÷7G"ƒB“°Ð Ð ’F4fÆG2Ò'&’‚#§W6W""ÓâG7¥W6W"“°Ð ’G7¤f÷VæBÒGF"ÓævWE7G&–ær‚'6VÆV7BW6W&æÖRg&öÒ&F6†V6²v†W&RW6W&æÖRÒ§W6W""ÂF4fÆG2“°Ð Ð ––b‡7G&ÆVâ‚G7¤f÷VæB’Ð ’G7¤f÷VæBÒ$Ç&VG’W†—7G2#°Ð –VÇ6PÐ ’G7¤f÷VæBÒ$FöW6âwBW†—7B#°Ð Ð ’F5&ÒÒ'&’‚#¦æÖR"ÓâG7¥W6W"Â#§72"ÓâG7¥72Â#¦6×"ÓâFä6×–B“°Ð Ð ’ Ð ’òôäõDRâ†÷W'2gFW"Æöv–â÷"6WBW‡—'—F–ÖRâââàÐ ’G7¤fÆG2ÒG7¥fÇVW2Ò"#°Ð Ð ––b‚Fäv—fT†÷W'2ãbbFäv—fUV÷FâÐ —°Ð ’G7¤fÆG2ãÒ"ÂÖ'V÷FÂv—fT†÷W'4gFW$Æöv–âÂ7V'67&—F–öåG—R#°Ð ’G7¥fÇVW2ãÒ"Â§V÷FÂ¦†÷W'2Â§G—R#°Ð ’F5&ÒÒ'&•öÖW&vR‚F5&ÒÂ'&’‚#§V÷F#ÓâFäv—fUV÷FÂ#¦†÷W'2#ÓâFäv—fT†÷W'2Â#§G—R"Óâ&Æ–Ö—FVB"’“°Ð —ÐÐ –VÇ6PÐ —°Ð ––b‚Fäv—fT†÷W'2âÐ —°Ð ’G7¤fÆG2ãÒ"Âv—fT†÷W'4gFW$Æöv–âÂ7V'67&—F–öåG—R#°Ð ’G7¥fÇVW2ãÒ"Â¦†÷W'2Â§G—R#°Ð ’F5&ÒÒ'&•öÖW&vR‚F5&ÒÂ'&’‚#¦†÷W'2#ÓâFäv—fT†÷W'2Â#§G—R"Óâ&W‡—'’"’“°Ð —ÐÐ –VÇ6PÐ ––b‚Fäv—fUV÷FâÐ —°Ð ’G7¤fÆG2ãÒ"ÂÖ'V÷FÂ7V'67&—F–öåG—R#°Ð ’G7¥fÇVW2ãÒ"Â§V÷FÂ§G—R#°Ð ’F5&ÒÒ'&•öÖW&vR‚F5&ÒÂ'&’‚#§V÷F#ÓâFäv—fUV÷FÂ#§G—R"Óâ'V÷F"’“°Ð —ÐÐ –VÇ6PÐ —°Ð —&–çB&VB‚$æV—F†W"V÷F÷"†÷W'2—27V6–f–VBââ&÷'F–ærâ"“°Ð —&WGW&ã°Ð —ÐÐ Ð —ÐÐ Ð Ð ’G7¥5ÂÒ&–ç6W'B–çFò&F6†V6²‡W6W&æÖRÂGG&–'WFRÂ÷ÂfÇVRÂ6×–væ–BÂ6öæf—&ÖVEF–ÖRG7¤fÆG2’fÇVW2ƒ¦æÖRÂt6ÆV'FW‡BÕ77v÷&BrÂs£ÒrÂ§72Â¦6×Âæ÷r‚’G7¥fÇVW2’#°Ð ’GF"ÓæW†V7WFR‚G7¥5ÂÂF5&Ò“°Ð Ð ’G7¥&÷w2ãÒG"‡FB‚G7¥W6W"’çFB‚G7¥72’çFB‚G7¤f÷VæB’çFB‚G7¥5Â’“² Ð —ÐÐ Ð —6†÷t6×–vâ‚Fä6×–B“°Ð ’ò÷&–çBF&ÆR‚G7¥&÷w2“°Ð§ÐÐ Ð Ð¦gVæ7F–öâ6†ævTw&÷WW6W'2‚Ð§°Ð —&–çB%7W÷6VBFòÆWB–÷RFBW6W'2Fòw&÷Wââ#°Ð Ð ’G7¤w&÷WæÖRÒ&WVW7B‚&æÒ"“°Ð ’G7¥W6W'2Ò&WVW7B‚'W6W'2"“°Ð ’F4–çFW&æÄGWÆ–6FW2Ò'&’‚“°Ð ’GW†V7WFRÒæWr4F#°Ð ’Fä6÷VçBÒ°Ð¢G7¥W6W$æÖU&÷w2Ò"#°Ð Ð ––b†—76WB‚Eõõ5E²'7V&Ö—B%Ò’Ð —°Ð ’F5W6W'2ÒW‡ÆöFR‚%Æâ"ÂG7¥W6W'2“°Ð Ð ––b†—76WB‚Eõõ5E²&vVæW&FR%Ò’Ð ’G7¥W6W$æÖU&÷w2ÒG"‡FB‚#Æ'#ävVæW&FVBW6W"æÖW3£Âö#â"’“°Ð –VÇ6PÐ ’G7¥W6W$æÖU&÷w2ÒG"‡FB‚#Æ'#å6×ÆRW6W"æÖW3£Âö#â"’“°Ð Ð –f÷&V6‚‚F5W6W'22G7¥W6W"Ð —°Ð ’G7¥W6W"Ò7G%÷&WÆ6R‚""Â""ÂG7¥W6W"“°Ð ’G7¥W6W"Ò7G%÷&WÆ6R‚"Ò"Â""ÂG7¥W6W"“°Ð ’G7¥W6W"Ò7G%÷&WÆ6R‚"Â"Â""ÂG7¥W6W"“°Ð ’G7¥W6W"Ò&Vu÷&WÆ6R‚rò…Ç2¢’…Çr¢’‚â¢’òrÂrC"rÂG7¥W6W"“°Ð Ð ––b‚7G&ÆVâ‚G7¥W6W"’Ð –6öçF–çVS°Ð Ð ––b‡7G&ÆVâ‚G7¥W6W"’ÂRÐ ’G7¥W6W"ãÒ&æFöÕ÷7G"ƒRÒ7G&ÆVâ‚G7¥W6W"’“°Ð –VÇ6PÐ ’G7¥W6W"Ò7V'7G"‚G7¥W6W"ÂÂR“°Ð Ð ’òô6†V6²–bW†—7G2æB–b6òÂ&æ6öÖ—¦R66RæB6†V6²v–àÐ –f÷"‚FâÒ²FâÂ²Fâ²²Ð —°Ð ’F4fÆG2Ò'&’‚#§W6W""ÓâG7¥W6W"“°Ð ’G7¤f÷VæBÒ4F#£¦vWE7G&–ær‚'6VÆV7BW6W&æÖRg&öÒ&F6†V6²v†W&RW6W&æÖRÒ§W6W""ÂF4fÆG2“°Ð Ð ––b‚7G&ÆVâ‚G7¤f÷VæB’Ð —°Ð ’òôæ÷B–WB–âFF&6Rââ6†VF²–bF†W&Rw2–çFW&æÂGWÆ–6FW2âàÐ ––b†–åö'&’‚G7¥W6W"ÂF4–çFW&æÄGWÆ–6FW2’Ð ’G7¤f÷VæBÒG7¥W6W#°Ð —ÐÐ Ð ––b‚7G&ÆVâ‚G7¤f÷VæB’Ð —°Ð ––b†—76WB‚Eõõ5E²&vVæW&FR%Ò’Ð —°Ð ’G7¤ÆörÒG7¥W6W"æw&VVâ‚"ÒvVæW&FVB"“°Ð ’F5&ÒÒ'&’‚#¦æÖR#ÓâG7¥W6W"Â#§72"Óâ&æFöÕ÷7G"ƒR’“°Ð ’GW†V7WFRÓæW†V7WFR‚&–ç6W'B–çFò&F6†V6²‡W6W&æÖRÂGG&–'WFRÂ÷ÂfÇVRÂ6öæf—&ÖVEF–ÖRÂ7V'67&—F–öåG—RÂÖ'V÷F’fÇVW2ƒ¦æÖRÂt6ÆV'FW‡BÕ77v÷&BrÂs£ÒrÂ§72Âæ÷r‚’ÂwV÷FrÃ’"ÂF5&Ò“°Ð Ð ’F5&ÒÒ'&’‚#¦æÖR#ÓâG7¥W6W"Â#¦w&÷W"ÓâG7¤w&÷WæÖR“°Ð ’GW†V7WFRÓæW†V7WFR‚&–ç6W'B–çFò&GW6W&w&÷W‡W6W&æÖRÂw&÷WæÖRÂ&–÷&—G’’fÇVW2ƒ¦æÖRÂ¦w&÷WÂ’"ÂF5&Ò“°Ð ’Fä6÷VçB²³°Ð —ÐÐ –VÇ6PÐ ’G7¤ÆörÒG7¥W6W#°Ð Ð ’G7¥W6W$æÖU&÷w2ãÒG"‡FB‚G7¤Æör’“°Ð Ð –'&•÷W6‚‚F4–çFW&æÄGWÆ–6FW2ÂG7¥W6W"“°Ð ’FâÒ#²òõFòW†—BF†RÆö÷àÐ —ÐÐ –VÇ6PÐ —°Ð ––b‚FâRÓÒÐ —°Ð ’G7¥W6W"ãÒ&æFöÕ÷7G"ƒ“°Ð —ÐÐ Ð ’òôf–æBæWrW6W"æÖRFòFW7BââàÐ ’Fä6†"Ò&æBƒÇ7G&ÆVâ‚G7¥W6W"’Ó“°Ð ’G7¤6†"Ò7V'7G"‚G7¥W6W"ÂFä6†"Ã“°Ð ’G7¥WW"Ò7G'F÷WW"‚G7¤6†"“°Ð Ð ––b‚G7¤6†"ÓÒG7¥WW"Ð ’G7¤6†"Ò7G'FöÆ÷vW"‚G7¤6†"“°Ð –VÇ6PÐ ’G7¤6†"ÒG7¥WW#°Ð Ð ’G7¥W6W"Ò7V'7G"‚G7¥W6W"ÃÂFä6†"’âG7¤6†"ç7V'7G"‚G7¥W6W"ÂFä6†"³“°Ð ’òòG7¥W6W$æÖU&÷w2ãÒG"‡FB‚%v2W6VBÇ&VG’ââæ÷rG'––æs¢G7¥W6W""’“°Ð —ÐÐ —ÐÐ Ð —ÐÐ Ð ––b†—76WB‚Eõõ5E²&vVæW&FR%Ò’Ð ’G7¥W6W$æÖU&÷w2ãÒG"‡FB‡&VB‚"‚Fä6÷VçBW6W"æÖW2vVæW&FVB’"’’“°Ð –VÇ6PÐ ’G7¥W6W$æÖU&÷w2ãÒG"‡FB‡&VB‚$äõDRF†—2—2§W7B6×ÆRâf–æÂW6W"æÖW2v–ÆÂF–ffW""’’“°Ð —ÐÐ Ð ’G7¥&÷w2ÒG"‡FB‚$w&÷W¢"’çFB†‚G7¤w&÷WæÖRÂ&–æFW‚ç‡öc×W6W'5öw&÷WfæÓÒ"âG7¤w&÷WæÖR’’’àÐ —G"‡FB‚tÆ—7BöbW6W'2FòFC¢rÃ"’’àÐ —G"‡FB‡F&ÆR‡G"‡FB‚sÇFW‡F&VæÖSÒ'W6W'2"&÷w3Ò##"6öÇ3Ò#C#ârâG7¥W6W'2â#Â÷FW‡F&Vâ"’çFB‚sÇ7â6Æ73Ò'F–v‡B#ârçF&ÆR‚G7¥W6W$æÖU&÷w2âsÂ÷7ãârÂv6Æ73Ò'F–v‡B"r’ÃÂwfÆ–vãÒ'F÷"6Æ73Ò'F–v‡B"r’’’Ã"’’àÐ —G"‡FB‚u7FRÆ—7BöbæÖR†÷"W6W"æÖW2’–âF†R&÷‚&÷fRæBF†Vâ6Æ–6²7V&Ö—BFò6VR†÷rF†R7—7FVÒv–ÆÂ–çFW'&WFRF†BrÃ"’“°Ð Ð ––b‚—76WB‚Eõõ5E²'7V&Ö—B%Ò’Ð ’G7¥&÷w2ãÒG"‡FB‚sÆ'WGFöâæÖSÒ'7V&Ö—B"G—SÒ'7V&Ö—B#å7V&Ö—CÂö'WGFöãârÃ"’“°Ð –VÇ6PÐ ––b‚—76WB‚Eõõ5E²&vVæW&FR%Ò’Ð ’G7¥&÷w2ãÒG"‡FB‚sÆ'WGFöâæÖSÒ&vVæW&FR"G—SÒ'7V&Ö—B#ävVæW&FRW6W'3Âö'WGFöããÆ–çWBG—SÒ&†–FFVâ"æÖSÒ'7V&Ö—B"fÇVSÒ##ârÃ"’“°Ð –VÇ6PÐ ’G7¥&÷w2ãÒG"‡FB‚uW6W"æÖW2vVæW&FVBrÃ"’“°Ð Ð —&–çBsÆf÷&Ò7F–öãÒ&–æFW‚ç‡öc×W6W'5ö6†ævVw'W6W'2fæÓÒrâG7¤w&÷WæÖRâr"ÖWF†öCÒ'÷7B#ârçF&ÆR‚G7¥&÷w2’âsÂöf÷&Óâs°Ð Ð§ÐÐ Ð¦gVæ7F–öâw&çD6×–våV÷F‚Ð§°Ð ’Fä6×–vä–BÒ&WVW7B‚&–B"“°Ð Ð§ÐÐ Ð¦gVæ7F–öâ&F—W5W6W'2‚Ð§°Ð ’F5W6W$F"ÒæWr4F#°Ð Ð ’G7¥W6W%&÷w2ÒG"‡F‚‚%W6W&æÖR"’çF‚‚$w&÷W"’çF‚‚%&–÷&—G’"’“°Ð ’F4fÆG2Ò'&’‚“°Ð —v†–ÆR‚F5W6W"ÒF5W6W$F"ÓæfWF6„æW‡B‚'6VÆV7B"çW6W&æÖRÂ&–÷&—G’Âræw&÷WæÖRg&öÒ&F6†V6²"¦ö–â&GW6W&w&÷WröârçW6W&æÖRÒ"çW6W&æÖR¦ö–â&Fw&÷W&WÇ’w"öâw"æw&÷WæÖRÒræw&÷WæÖR"ÂF4fÆG2’Ð —°Ð ’G7¥W6W%&÷w2ãÒG"‡FB‚F5W6W%²'W6W&æÖR%Ò’çFB‚F5W6W%²&w&÷WæÖR%Ò’çFB‚F5W6W%²'&–÷&—G’%Ò’“°Ð —ÐÐ Ð ’G7¥W6W%&÷w2ãÒG"‡FB‚#Æ'#ääõDRF†W6R&RF†RW6W'2v†ò&R6WBWFò&RÆÆ÷vVBFòÆöv–âöâF†R&F—W26W'fW"W6–æruVçFW'&—6RWF†çF–6F–öââ"Ã2’“°Ð Ð —&–çBF&ÆR‚G7¥W6W%&÷w2“°Ð§ÐÐ Ð¦gVæ7F–öâ6†V6µfÆ–E6W76–öâ‚Ð§°Ð ’GF"ÒæWr4F#°Ð ’F4fÆG2Ò'&’‚#¦—#ÓâEõ4U%dU%²u$TÔõDUôDE"uÒ“°Ð Ð ’Få6W76–öä–BÒGF"ÓævWE7G&–ær‚'6VÆV7B6W76–öä–Bg&öÒ6W76–öâv†W&R7F—fRÒæB•Ò¦—÷&FW"'’6W76–öæ–BFW62Æ–Ö—B"ÂF4fÆG2“°Ð Ð ––b‚Få6W76–öä–BÐ —°Ð —&–çB&VB‚%–÷R6VVÒÆövvVB–â†W&RÂ'WBF†W&Rw2æò&Vv—7FW&VB7F—fR6W76–öâ‡–÷RFòæ÷B†fR66W72’âG'’FòÆör÷WBæB&6²–â†W&RFò&W7VÇfRF†R&ö&ÆVÒ“Æ'#â"“°Ð —ÐÐ ’òöVÇ6PÐ ’òð—&–çB%6W76–öã¢Få6W76–öä–CÆ'#â#°Ð§ÐÐ Ð£óàÐ 