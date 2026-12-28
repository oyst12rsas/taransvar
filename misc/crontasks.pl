#crontasks
#cron is the linux system for scheduled tasks. To schedule tasks, issue:  
#sudo crontab -u root -e
#To run it every 5 minutes, add this:
#* * * * * sudo perl <insert correct path>/crontasks.pl
#NOTE! This script needs to load programming/misc/func.pm. For that, use lib statement below should be set properly.. 
#Great if you test the generic ones.. If they're not working, you may have to hard code (like I had to).  
#NOTE! Since this script is run as cron task, and from other dir, the path has to be hardcoded. diagnose.pl will change <developer> to /<your user name>/

use lib ('/root/taransvar/perl');
#use lib ('.');
		
use strict;
use warnings;
use autodie;
use DBI;
use func;	#NOTE! See comment above regarding lib..
use lib_dhcp;
use lib_cron;
use lib_net;
use upgrade_status qw(softwareForReport upgradeReceipt);
use status_issues qw(status_issues);

use POSIX qw(setsid);
use Fcntl qw(:flock);
use FindBin;
use lib $FindBin::Bin;
use receiver_event_policy qw(is_receiver_rejection receiver_report_category);
use LWP::UserAgent;		#Using this for posting status to partners
use IO::Socket::INET;	#Using this for fire and forget status to partners

print "Usage:\nperl crontasks.pl\tRun only debugging tasks then quit.\nperl crontasks.pl cron\t\tTo run as by cron\nperl crontasks.pl status\tSend one status report and quit\nperl crontasks.pl force\t\tStart even if crontasks.pl already running\nperl crontasks.pl threats\tRun dedicated receiver reporting\n";

#Prevent that multiple instances are running by using lock file
my $receiverOnly = defined($ARGV[0]) && $ARGV[0] eq "threats";
my $szCrontasksLockFileName = '/tmp/crontasks.lock';
my $lock_fh;   # must stay alive

if (!$ARGV[0] || ($ARGV[0] ne "force" && $ARGV[0] ne "status" && !$receiverOnly))
{
	open($lock_fh, '>', $szCrontasksLockFileName) or die "Cannot open lock file: $!";
	flock($lock_fh, LOCK_EX | LOCK_NB) or die "Already running. Aborting.\n";
}
# keep $fh open for whole script lifetime
print "Able to lock crontasks lock file.\n";

sub readConfig
{
	my $cfgFile = "/etc/tarasec.conf";
    my %cfg;

	if (! -e $cfgFile) {
		print "Config file not found: $cfgFile\nSet list of additional services to check:\nSERVICES=comma,separated,list,of,services\n\n";
		return \%cfg;
	}

    open(my $fh, '<', $cfgFile);# or die "Cannot open $cfgFile: $!";

    while (<$fh>) {
        chomp;
        s/^\s+|\s+$//g;

        next if /^#/;
        next if /^$/;

        my ($key, $value) = split(/\s*=\s*/, $_, 2);
        $cfg{$key} = $value if defined $key;
    }

    close($fh);

    return \%cfg;
}


sub serviceEnabled {
	my ($service) = @_;
	return system("systemctl", "is-enabled", "--quiet", $service) == 0;
}

sub checkServices {
	my ($isGlobalDbServer) = @_;
	# Packet-ingestion workers belong on traffic-processing nodes, not on the
	# central coordination/database server. Gateway
	# routing is provided by firewall rules, tarakernel and taralink; there is
	# no tarasec-gateway.service unit to monitor.
	my @services = $isGlobalDbServer ? () : (
		"worker_read_dmesg",
		"worker_conntrack",
	);

	my $cfg = readConfig();
	print($cfg->{SERVICES} // "");

	print "\n\nChecking services:\n";

	my @errors;
	my @configServices = grep { length } split /,/, ($cfg->{SERVICES} // '');
	my @merged = (@services, @configServices);

	foreach my $service (@merged) {
		if (system("systemctl", "is-active", "--quiet", $service) == 0) {
   		print "$service is RUNNING\n";
		} else {
   		print "$service is NOT running\n";
			push @errors, $service;
		}
	}

	# Timer-driven one-shot jobs are not in the list above; systemd knows when they fail.
	my %listed = map { ($_ => 1, "$_.service" => 1) } @errors;
	foreach my $unit (failedTaraSecUnits()) {
		next if $listed{$unit}++;
		print "$unit FAILED\n";
		push @errors, $unit;
	}

	if (scalar(@errors)) {
		return join(",", @errors);
	} else {
		return "";
	}
}
sub failedTaraSecUnits {
	my @units;
	open(my $fh, '-|', 'systemctl', 'list-units', '--state=failed', '--no-legend', '--plain', 'tarasec-*') or return @units;
	while (my $line = <$fh>) {
		my ($unit) = split ' ', $line;
		push @units, $unit if defined $unit && $unit =~ /^tarasec-[A-Za-z0-9\@_.:-]+$/;
	}
	close $fh;
	return @units;
}
sub configuredSshPort {
	my $nPort = 22;
	my $szConfig = "/etc/tarasecfw.conf";

	if (open(my $fh, '<', $szConfig)) {
		while (my $szLine = <$fh>) {
			next if $szLine =~ /^\s*#/;
			if ($szLine =~ /^\s*SSH_PORT\s*=\s*["']?([0-9]+)["']?\s*(?:#.*)?$/) {
				$nPort = $1 + 0;
				last;
			}
		}
		close($fh);
	}

	return ($nPort >= 1 && $nPort <= 65535) ? $nPort : 0;
}

sub tcpPortListening {
	my ($nPort) = @_;
	return 0 unless $nPort;

	my $szHexPort = sprintf("%04X", $nPort);
	foreach my $szSocketTable ("/proc/net/tcp", "/proc/net/tcp6") {
		next unless open(my $fh, '<', $szSocketTable);
		while (my $szLine = <$fh>) {
			$szLine =~ s/^\s+//;
			my @cFields = split(/\s+/, $szLine);
			next unless scalar(@cFields) > 3;
			my (undef, $szPort) = split(/:/, $cFields[1], 2);
			if (defined($szPort) && uc($szPort) eq $szHexPort && $cFields[3] eq "0A") {
				close($fh);
				return 1;
			}
		}
		close($fh);
	}

	return 0;
}
sub checkDisableSshChange {
	my $dbh = getConnection();
	my $sthSetup = $dbh->prepare("select iptablesAllowPing, coalesce(CAST(iptablesAllowSsh as UNSIGNED),0) as iptablesAllowSsh, sshPort, whoMaySsh, iptablesSetupChanged from setup where iptablesSetupChanged limit 1");
	$sthSetup->execute() or die "execution failed: $sthSetup->errstr()";
	if (my $cSetup = $sthSetup->fetchrow_hashref()) {
		print "ssh setup CHANGED...\n";

		my $allowSsh = $cSetup->{"iptablesAllowSsh"};

		my $file = "/etc/tarasecfw.conf";

		open(my $in, "<", $file) or die "Cannot open $file: $!";

		my @lines;
		my $found = 0;

		while (my $line = <$in>) {
    		if ($line =~ /^ALLOW_SSH=/) {
        		$line = "ALLOW_SSH=$allowSsh\n";
        		$found = 1;
    		}
    		push @lines, $line;
		}

		close($in);

		push @lines, "\nALLOW_SSH=$allowSsh\n" unless $found;

		open(my $out, ">", $file) or die "Cannot write $file: $!";
		print $out @lines;
		close($out);		
		print "$file changed: ALLOW_SSH=$allowSsh\n";
		my $szFwScript = "/root/taransvar/perl/firewall.sh";
		`bash $szFwScript`;
		print "FW updated: bash $szFwScript\n\n";

		my $sthSetup = $dbh->prepare("update setup set iptablesSetupChanged = b'0'");
		$sthSetup->execute() or die "execution failed: $sthSetup->errstr()";
	} else {
		print "ssh setup NOT changed...\n";
	}
	$sthSetup->finish();
}

sub agentStatusForReport {
	no autodie qw(open close);
	my ($szConfig, $szSnapshot, $now) = @_;
	$szConfig //= "/etc/tarasec-server-manager.conf";
	$szSnapshot //= "/var/lib/tarasec/agent-status.json";
	$now //= time();
	return undef unless -e $szConfig || -e $szSnapshot;
	my $reopen;
	if (open(my $fhConfig, "<", $szConfig)) {
		while (my $line = <$fhConfig>) {
			if (!defined($reopen) && $line =~ /^\s*SSH_GOOGLE_REOPEN_ENABLED\s*=\s*([^#]*?)[ 	]*(?:#.*)?$/i) {
				my $setting = $1;
				$setting =~ s/^['"]+|['"]+$//g;
				$reopen = $setting =~ /^(yes|true|on|1)$/i;
			}
			if ($line =~ /^\s*AI_STATUS_REPORT_ENABLED\s*=\s*['"]?(no|false|off|0)['"]?\s*(?:#.*)?$/i) {
				close($fhConfig);
				return "report disabled";
			}
		}
		close($fhConfig);
	}
	my %health = $reopen ? (worker => { %{approvalWorkerState($now)}, google_ssh_reopen => 1 }) : ();
	return { status => "unavailable", reason => "no_recent_assessment", %health }
		unless -f $szSnapshot && -r $szSnapshot && (-s $szSnapshot // 0) <= 16384;
	open(my $fhSnapshot, "<", $szSnapshot) or
		return { status => "unavailable", reason => "no_recent_assessment", %health };
	my $szRaw = do { local $/; <$fhSnapshot> };
	close($fhSnapshot);
	my $value = eval { JSON::decode_json($szRaw // "") };
	return { status => "unavailable", reason => "invalid_assessment", %health }
		unless ref($value) eq "HASH" && defined($value->{checked_at}) &&
		$value->{checked_at} =~ /^\d+$/;
	delete $value->{approval_heartbeat} unless $reopen;
	my $heartbeat = $value->{approval_heartbeat};
	if (ref($heartbeat) eq "HASH" && ($heartbeat->{accepted_at} // "") =~ /^\d+$/) {
		my $elapsed = $now - $heartbeat->{accepted_at};
		$heartbeat->{age_seconds} = $elapsed if $elapsed >= 0;
	}
	my $age = $now - $value->{checked_at};
	if ($age > 180 || $age < -60) {
		my $stale = { status => "stale", age_seconds => $age,
			worker => $health{worker} // approvalWorkerState($now) };
		$stale->{approval_heartbeat} = $value->{approval_heartbeat}
			if $reopen && ref($value->{approval_heartbeat}) eq "HASH";
		return $stale;
	}
	$value->{worker} = $health{worker} if $reopen;
	$value->{age_seconds} = $age < 0 ? 0 : $age;
	return $value;
}

# Why the snapshot stopped refreshing: the approval worker's timer and last run.
# Read-only systemd properties; no journal text, which can contain secrets.
sub approvalWorkerState {
	no autodie qw(open close);
	my ($now) = @_;
	my %state;
	for my $unit (["timer", "tarasec-agent-approvals.timer",
	              "ActiveState,UnitFileState,NextElapseUSecMonotonic,NextElapseUSecRealtime"],
	              ["coordinator", "tarasec-node-coordinator.service", "ActiveState"],
	              ["service", "tarasec-agent-approvals.service", "ActiveState,Result,ExecMainStatus,ExecMainExitTimestamp"]) {
		my ($key, $name, $props) = @$unit;
		open(my $fh, "-|", "systemctl", "show", $name, "--no-pager", "--property=$props") or next;
		while (my $line = <$fh>) {
			chomp $line;
			my ($prop, $val) = split(/=/, $line, 2);
			next unless defined $val && length $val;
			$val = substr($val, 0, 40);
			if ($prop eq "ExecMainExitTimestamp") {
				if ($val =~ /^[a-zA-Z0-9 :+.-]+$/ &&
					open(my $date, "-|", "date", "-d", $val, "+%s")) {
					my $epoch = <$date>;
					close($date);
					$state{service_last_run_age} = $now - $epoch if defined $epoch && $epoch =~ /^\d+$/;
				}
			} elsif ($prop =~ /^NextElapseUSec/) {
				$state{timer_scheduled} ||= 0;
				$state{timer_scheduled} = 1 unless $val =~ /^(?:0(?:us)?|n\/a|infinity|never)$/i;
			} else {
				$state{$key . "_" . lc($prop)} = $val;
			}
		}
		close($fh);
	}
	return \%state;
}

sub statusDeploymentMode {
	no autodie qw(open);
	my ($szPath) = @_;
	$szPath //= "/etc/tarasec-deployment-mode";
	open(my $fh, "<", $szPath) or return "";
	my $mode = <$fh> // "";
	close($fh);
	$mode =~ s/^\s+|\s+$//g;
	return lc($mode);
}

sub configuredNodeGatewayRole {
	no autodie qw(open);
	my ($szConfig) = @_;
	$szConfig //= "/etc/tarasecfw.conf";
	open(my $fh, "<", $szConfig) or return undef;
	my $role;
	while (my $line = <$fh>) {
		$role = $1 if $line =~ /^\s*IS_GATEWAY\s*=\s*['"]?([01])['"]?\s*(?:#.*)?$/;
	}
	close($fh);
	return $role;
}

sub hotspotStatusServer {
	no autodie qw(open);
	my ($config) = @_;
	open(my $fh, '<', $config) or return;
	while (my $line = <$fh>) {
		next unless $line =~ /^\s*DBSERVER\s*=\s*["']?(100[.]68[.](\d{1,3})[.](\d{1,3}))["']?\s*(?:#.*)?$/;
		my ($ip, $third, $fourth) = ($1, $2, $3);
		return $ip if $third <= 255 && $fourth <= 255;
	}
	return;
}

sub reportStatus {
	my ($dbh, $nTimeStarted) = @_;
	use JSON;

	my %json;
	$json{"software"} = softwareForReport();

	my $sthSetup = $dbh->prepare("select adminIP as nAdminIp, publicIP as nPublicIp, nettmask as aNettmask, LPAD(HEX(nettmask), 8, '0') as nettmask, secondsSinceBoot, TIMESTAMPDIFF(SECOND, dmesgUpdated, NOW()) AS dmesg, inet_ntoa(globalDb1ip) as Db1, inet_ntoa(globalDb2ip) as Db2, inet_ntoa(globalDb3ip) as Db3, systemError, coalesce(systemErrorSeverity,0) as systemErrorSeverity, TIMESTAMPDIFF(SECOND, systemErrorSet, NOW()) AS systemErrorAge, CAST(isGlobalDbServer AS UNSIGNED) as isGlobalDbServer, CAST(hotspot AS UNSIGNED) as hotspot, coalesce(internalNic,'') as internalNic from setup") or die "prepare statement failed: $dbh->errstr()";
	$sthSetup->execute() or die "execution failed: $sthSetup->errstr()";
	my $cSetup = $sthSetup->fetchrow_hashref();
	$sthSetup->finish();
	my $isGlobalDbServer = (defined $cSetup->{"isGlobalDbServer"} && $cSetup->{"isGlobalDbServer"}+0 == 1);
	# A gateway may be a hotspot, have a configured internal interface, or be a
	# headless NetBird router with only an active MASQUERADE rule (for example
	# Squash). Derive this here instead of depending on a nonexistent helper.
	my $szNatPostrouting = $isGlobalDbServer ? "" : `/usr/sbin/iptables -t nat -S POSTROUTING 2>/dev/null`;
	my $inferredGateway = (
		(defined($cSetup->{"hotspot"}) && $cSetup->{"hotspot"}+0 == 1) ||
		(defined($cSetup->{"internalNic"}) && $cSetup->{"internalNic"} ne "") ||
		$szNatPostrouting =~ /(?:^|\\s)-j\\s+MASQUERADE(?:\\s|$)/m
	);
	# Explicit node role takes precedence over legacy hotspot and NAT inference.
	my $configuredRole = configuredNodeGatewayRole();
	my $isGateway = !$isGlobalDbServer &&
		(defined($configuredRole) ? $configuredRole eq "1" : $inferredGateway);
	$json{"role"} = $isGlobalDbServer ? "global_db" : ($isGateway ? "gateway" : "node");
	$json{"sshListen"} = tcpPortListening(configuredSshPort()) ? 1 : 0;
	my $agentStatus = agentStatusForReport();
	$json{"aiAgent"} = $agentStatus if defined $agentStatus;

	my $adminIp = netbirdIPv4();
	my $publicIp = defaultRouteIPv4();
	my $adminNumber = defined($adminIp) ? unpack('N', Socket::inet_aton($adminIp)) : undef;
	my $publicNumber = defined($publicIp) ? unpack('N', Socket::inet_aton($publicIp)) : undef;
	if ((!defined($cSetup->{nAdminIp}) && defined($adminNumber)) ||
		(defined($cSetup->{nAdminIp}) && (!defined($adminNumber) || $cSetup->{nAdminIp} != $adminNumber)) ||
		(!defined($cSetup->{nPublicIp}) && defined($publicNumber)) ||
		(defined($cSetup->{nPublicIp}) && (!defined($publicNumber) || $cSetup->{nPublicIp} != $publicNumber))) {
		my $updateAddress = $dbh->prepare('UPDATE setup SET adminIP = INET_ATON(?), publicIP = INET_ATON(?)');
		$updateAddress->execute($adminIp, $publicIp);
		$updateAddress->finish();
	}
	# Keep the stable management identity as the report key; expose the default-route address separately.
	$json{"ip"} = (defined($adminNumber) ? $adminNumber : 0);
	$json{"adminIP"} = (defined($adminNumber) ? $adminNumber : 0);
	$json{"publicIP"} = (defined($publicNumber) ? $publicNumber : 0);
	$json{"nett"} = (defined $cSetup->{"nNettmask"}?$cSetup->{"nNettmask"}:0);
	$json{"boot"} = $cSetup->{"secondsSinceBoot"}+0;
	$json{"msg"} = $cSetup->{"dmesg"};
	$json{"err"} = (defined $cSetup->{"systemError"}?$cSetup->{"systemError"}:"");
	$json{"errSev"} = (defined $cSetup->{"systemErrorSeverity"}?$cSetup->{"systemErrorSeverity"}+0:0);
	$json{"errAge"} = (defined $cSetup->{"systemErrorAge"}?$cSetup->{"systemErrorAge"}+0:-1);

	my $szTaralink = "/root/taransvar/taralink";
	$json{"lnk"} = (programRunningLockFileHeld("/tmp/taralink.lock")?1:0);
	my $bSystemdManaged = -e "/etc/tarasec/taralink-managed-by-systemd";

	# Keep corrected fail-open modules loaded; remove only legacy fail-closed
	# modules when the userspace controller is unavailable.
	my $szFailOpenParameter = "/sys/module/tarakernel/parameters/fail_open_without_config";
	my $bKernelFailOpen = 0;
	if (moduleRunning("tarakernel") && -r $szFailOpenParameter && open(my $fhFailOpen, "<", $szFailOpenParameter)) {
		my $szFailOpen = <$fhFailOpen>;
		close($fhFailOpen);
		$bKernelFailOpen = (defined($szFailOpen) && $szFailOpen =~ /^\s*(?:1|y|yes)\s*$/i);
	}
	if (!-x $szTaralink) {
		if (moduleRunning("tarakernel") && !$bKernelFailOpen) {
			system("modprobe -r tarakernel");
			saveWarning("Legacy fail-closed tarakernel was unloaded because $szTaralink is unavailable; routed traffic remains enabled.\n");
		}
		setSystemError(8, "Protection degraded: Taralink is unavailable. Forwarded traffic is allowed without TaraSec inspection.");
		$json{"knl"} = (moduleRunning("tarakernel")?"1":0);
		$json{"lnk"} = 0;
	} elsif ($bSystemdManaged && !$json{"lnk"}) {
		# An inactive systemd-managed service may be deliberately stopped for
		# maintenance or containment.  Cron must not defeat that state by
		# independently loading tarakernel or launching the legacy binary.
		if (moduleRunning("tarakernel")) {
			system("modprobe -r tarakernel");
		}
		setSystemError(8, "Protection unavailable: systemd-managed Taralink is not running. Tarakernel remains unloaded.");
		$json{"knl"} = (moduleRunning("tarakernel")?"1":0);
		$json{"lnk"} = 0;
	} else {
		if (!moduleRunning("tarakernel")) {
			system("modprobe tarakernel");
			saveWarning("Tarakernel was not running when reporting status. Trying to start it\n");
		}

		if (!$json{"lnk"}) {
			# systemd owns restart policy on standardized installations.
			system("nohup $szTaralink >>/tmp/taralink.log 2>&1 &");
			sleep(7);	# Allow taralink to acquire its lock and configure tarakernel.
			$json{"lnk"} = (programRunningLockFileHeld("/tmp/taralink.lock")?1:0);
			if ($json{"lnk"}) {
				saveWarning("Taralink was not running when reporting status. Seems like managed to start it\n");
			} else {
				my $bStillFailOpen = 0;
				if (moduleRunning("tarakernel") && -r $szFailOpenParameter && open(my $fhFailOpen, "<", $szFailOpenParameter)) {
					my $szFailOpen = <$fhFailOpen>;
					close($fhFailOpen);
					$bStillFailOpen = (defined($szFailOpen) && $szFailOpen =~ /^\s*(?:1|y|yes)\s*$/i);
				}
				system("modprobe -r tarakernel") if moduleRunning("tarakernel") && !$bStillFailOpen;
				setSystemError(8, "Protection degraded: Taralink failed to start. Forwarded traffic is allowed without TaraSec inspection.");
				saveWarning("*** WARNING *** Taralink failed to start; ".($bStillFailOpen?"fail-open tarakernel remains active":"legacy tarakernel was unloaded").".\n");
			}
		}
		$json{"knl"} = (moduleRunning("tarakernel")?"1":0);
	}

	# Data age measures activity, not pipeline health: an idle machine may
	# legitimately have no new kernel or traffic records. Report the processes
	# required to collect those records separately.
	$json{"dmesgOk"} = $isGlobalDbServer ? 1 :
		(system("systemctl", "is-active", "--quiet", "worker_read_dmesg.service") == 0 ? 1 : 0);
	$json{"trfcOk"} = $isGlobalDbServer ? 1 :
		(($json{"knl"} eq "1" && $json{"lnk"} eq "1") ? 1 : 0);

#	$json{"cron"} = (programRunning("crontasks.pl")?"1":0);

	my $bLockFileHeld = (programRunningLockFileHeld($szCrontasksLockFileName)?1:0);
	print "Crontab lock file is ".($bLockFileHeld?"held (crontasks.pl is running)\n":"NOT HELD. (crontasks.pl is NOT running)")."\n";

	$json{"cron"} = ($bLockFileHeld?1:0);	#Doesn't make sense... Not getting here unless the script is running. Put it in separate checking script

	chomp(my $line = `df -h / | tail -1`);
	my @f = split(/\s+/, $line);
	$json{"df"} = "$f[1] $f[2] $f[3]";

	$json{"ld"} = `cut -d' ' -f1-3 /proc/loadavg`;
	chomp($json{"ld"});
	# Load average is a queue length, so interpret it relative to CPU capacity
	# at the dashboard rather than labeling ordinary multi-core load as failure.
	my $nCpuCount = `getconf _NPROCESSORS_ONLN 2>/dev/null`;
	chomp($nCpuCount);
	$json{"cpuCount"} = int($nCpuCount) if defined($nCpuCount) && $nCpuCount =~ /^\d+$/ && $nCpuCount > 0;

	$json{"mem"} = `free -h | awk '/Mem:/ {print \$3 "/" \$2}'`;
	chomp($json{"mem"});

	# Lightweight CPU interval metrics. /proc/stat exposes cumulative counters,
	# so comparing this heartbeat with the previous one measures the whole minute
	# without running top or adding a sampling delay.
	my $szMetricStateFile = "/tmp/tarasec-status-counters.json";
	my %metricNow;
	$metricNow{"time"} = time;

	if (open(my $fhCpu, "<", "/proc/stat")) {
		my $szCpuLine = <$fhCpu>;
		close($fhCpu);
		if (defined($szCpuLine) && $szCpuLine =~ /^cpu\s+(.+)$/) {
			my @cpu = split(/\s+/, $1);
			my $nTotal = 0;
			$nTotal += $_ for @cpu;
			$metricNow{"cpuTotal"} = $nTotal + 0;
			$metricNow{"cpuIdle"} = ($cpu[3] // 0) + 0;
			$metricNow{"cpuWait"} = ($cpu[4] // 0) + 0;
		}
	}


	my $metricPrevious = {};
	if (-f $szMetricStateFile && open(my $fhMetricRead, "<", $szMetricStateFile)) {
		local $/;
		my $szPrevious = <$fhMetricRead>;
		close($fhMetricRead);
		my $decoded = eval { decode_json($szPrevious) };
		$metricPrevious = $decoded if ref($decoded) eq "HASH";
	}

	if (defined($metricPrevious->{"time"})) {
		my $nElapsed = $metricNow{"time"} - $metricPrevious->{"time"};
		my $nCpuTotal = ($metricNow{"cpuTotal"} // 0) - ($metricPrevious->{"cpuTotal"} // 0);
		my $nCpuIdle = ($metricNow{"cpuIdle"} // 0) - ($metricPrevious->{"cpuIdle"} // 0);
		my $nCpuWait = ($metricNow{"cpuWait"} // 0) - ($metricPrevious->{"cpuWait"} // 0);

		if ($nCpuTotal > 0) {
			$json{"cpu"} = sprintf("%.1f", 100 * ($nCpuTotal - $nCpuIdle - $nCpuWait) / $nCpuTotal) + 0;
			$json{"cpuWait"} = sprintf("%.1f", 100 * $nCpuWait / $nCpuTotal) + 0;
		}
	} else {
		# On the first heartbeat after boot there is no prior sample. Publish
		# meaningful averages immediately rather than making the dashboard claim
		# that these metrics are unsupported.
		my $nCpuTotal = $metricNow{"cpuTotal"} // 0;
		my $nCpuIdle = $metricNow{"cpuIdle"} // 0;
		my $nCpuWait = $metricNow{"cpuWait"} // 0;
		if ($nCpuTotal > 0) {
			$json{"cpu"} = sprintf("%.1f", 100 * ($nCpuTotal - $nCpuIdle - $nCpuWait) / $nCpuTotal) + 0;
			$json{"cpuWait"} = sprintf("%.1f", 100 * $nCpuWait / $nCpuTotal) + 0;
		}
	}

	if (open(my $fhMetricWrite, ">", "/tmp/tarasec-status-counters.json.tmp")) {
		print $fhMetricWrite encode_json(\%metricNow);
		close($fhMetricWrite);
		rename("/tmp/tarasec-status-counters.json.tmp", $szMetricStateFile);
	}

	# Read-only routed traffic and authenticated SSH sessions. Unknown is not zero.
	my $activityPath = __FILE__;
	$activityPath =~ s{[^/]+$}{unit_activity.py};
	if (open(my $activityPipe, "-|", "/usr/bin/python3", $activityPath)) {
		local $/;
		my $activityText = <$activityPipe>;
		if (close($activityPipe)) {
			my $activity = eval { JSON::decode_json($activityText) };
			if (ref($activity) eq "HASH") {
				$json{"unitActivity"} = $activity;
				$json{"usr"} = $activity->{"clients"} if defined $activity->{"clients"};
			}
		}
	}

	# SSH login controls still missing on this node (read-only, cached 5 min).
	my $sshControlsPath = __FILE__;
	$sshControlsPath =~ s{[^/]+$}{ssh_controls_status.py};
	if (-f $sshControlsPath && open(my $sshPipe, "-|", "/usr/bin/python3", $sshControlsPath)) {
		local $/;
		my $sshText = <$sshPipe>;
		if (close($sshPipe)) {
			my $ssh = eval { JSON::decode_json($sshText) };
			$json{"sshCtl"} = { missing => $ssh->{"missing_labels"}, checked => $ssh->{"checked_at"} }
				if ref($ssh) eq "HASH" && ref($ssh->{"missing_labels"}) eq "ARRAY";
		}
	}

	#Find seconds since the last dmesg was logged.
	my $szSQL = "select TIMESTAMPDIFF(SECOND, created, NOW()) AS seconds_since from dmesg order by dmesgId desc limit 1";
	my $sth = $dbh->prepare($szSQL);
	$sth->execute() or die "execution failed: $sthSetup->errstr()";
	my $cSeconds = $sth->fetchrow_hashref();
	$json{"dmesg"} = $cSeconds->{"seconds_since"};
	$sth->finish();

	#Find seconds since last traffic record
	$szSQL = "SELECT  TIMESTAMPDIFF(SECOND, coalesce(lastSeen, created), NOW()) AS seconds_since from traffic T order by trafficId desc limit 1";
	my $sthLast = $dbh->prepare($szSQL);
	$sthLast->execute() or die "execution failed: $sthSetup->errstr()";
	$cSeconds = $sthLast->fetchrow_hashref();
	$json{"trfc"} = $cSeconds->{"seconds_since"};
	$sthLast->finish();

	# Report active SQL work separately from idle/open connections.  The old
	# sqlThrds value used Threads_connected and was consequently labelled as
	# "busy" even when every connection was sleeping.
	$szSQL = "SHOW STATUS WHERE Variable_name IN ('Threads_running','Threads_connected')";
	$sth = $dbh->prepare($szSQL);
	$sth->execute() or die "execution failed: $sthSetup->errstr()";
	while (my $rec = $sth->fetchrow_hashref()) {
		if ($rec->{"Variable_name"} eq "Threads_running") {
			$json{"sqlThrds"} = $rec->{"Value"};
		} elsif ($rec->{"Variable_name"} eq "Threads_connected") {
			$json{"sqlConns"} = $rec->{"Value"};
		}
	}
	$sth->finish();

	# A count alone is not enough to diagnose a growing Threads_running value.
	# Report a compact command/state breakdown without query text or credentials.
	$szSQL = "SELECT COMMAND, COALESCE(NULLIF(STATE,''),'no state') AS threadState, COUNT(*) AS threadCount " .
		"FROM information_schema.PROCESSLIST WHERE ID <> CONNECTION_ID() AND COMMAND <> 'Sleep' " .
		"GROUP BY COMMAND, COALESCE(NULLIF(STATE,''),'no state') ORDER BY threadCount DESC LIMIT 8";
	$sth = $dbh->prepare($szSQL);
	$sth->execute() or die "execution failed: $sth->errstr()";
	my @cSqlActive;
	while (my $rec = $sth->fetchrow_hashref()) {
		push @cSqlActive, $rec->{"COMMAND"}.":".$rec->{"threadState"}."=".$rec->{"threadCount"};
	}
	$sth->finish();
	$json{"sqlActive"} = join(",", @cSqlActive);

	#Check if boot is required, updates available and time of last automatic update
	$json{"bootReq"} = -e "/var/run/reboot-required" ? 1 : 0;

	# apt-check is relatively expensive. Refresh it hourly and reuse the cached
	# result in each minute heartbeat.
	my $szAptCacheFile = "/tmp/tarasec-apt-check.cache";
	my $updates = "";
	if (-f $szAptCacheFile && time - (stat($szAptCacheFile))[9] < 3600) {
		if (open(my $fhAptRead, "<", $szAptCacheFile)) {
			$updates = <$fhAptRead> // "";
			close($fhAptRead);
		}
	} else {
		$updates = `/usr/lib/update-notifier/apt-check 2>&1`;
		chomp $updates;
		if (open(my $fhAptWrite, ">", "${szAptCacheFile}.$$")) {
			print $fhAptWrite $updates;
			close($fhAptWrite);
			rename("${szAptCacheFile}.$$", $szAptCacheFile);
		}
	}
	chomp $updates;
	$json{"updates"} = $updates;

	#$json{"updates"} = `/usr/lib/update-notifier/apt-check`;
	
	#$json{"lastUpdate"} = `stat -c %y /var/lib/apt/periodic/update-success-stamp`;
	my $file = "/var/lib/apt/periodic/update-success-stamp";
	if (-e $file) {
		my $seconds_since = time - (stat($file))[9];		
		$json{"lstUp"} = $seconds_since;
	} else {
		$json{"lstUp"} = -1;
	}

	#Check running services 
	$json{"srvcNtOk"} = checkServices($isGlobalDbServer);

	# The global DB server receives application reports directly. It is not a
	# packet-forwarding node and therefore has no rsyslog forwarding target.
	if ($isGlobalDbServer) {
		$json{"rsyslog"} = "log:n/a,rsyslog:n/a,setup:";
	} else {
		#Check log forwarding.
		# Inspect the complete filter tables. The firewall now logs from scoped
		# custom chains, and may have distinct IPv4 and IPv6 rules; parsing only
		# the formatted IPv4 listing can report a false missing-LOG warning.
		my $szIptablesLog = `sudo -n iptables-save -t filter 2>/dev/null`;
		my $szIp6tablesLog = `sudo -n ip6tables-save -t filter 2>/dev/null`;
		my $bLog4 = $szIptablesLog =~ /^-A \S+ .*?-j LOG .*?--log-prefix "TARASEC_/m ? 1 : 0;
		my $bLog6 = $szIp6tablesLog =~ /^-A \S+ .*?-j LOG .*?--log-prefix "TARASEC_/m ? 1 : 0;
		
		my $szStatus = "";
	
		if ($isGateway)
		{
			# Gatekeeper requires both filter families on dual-stack gateways.
			$szStatus = "log:".($bLog4 && $bLog6 ? 1 : 0).",log4:$bLog4,log6:$bLog6";
		}
		else
		{
			# Ordinary nodes forward logs but do not require a gateway LOG rule.
	   		$szStatus = "log:n/a";
		}
	
		my $rsyslogActive = `systemctl is-active rsyslog 2>/dev/null`;
		chomp $rsyslogActive;
	
		$szStatus .= ",rsyslog:$rsyslogActive";
	
		#Alternative ways to report rsyslog setup
		#UDP rsyslog: 	grep -R "@" /etc/rsyslog.conf /etc/rsyslog.d/
		#TCP:			grep -R "@@" /etc/rsyslog.conf /etc/rsyslog.d/
		#or: 			action(type="omfwd" target="192.168.1.10" port="514" protocol="udp")
		#regardless of syntax: grep -R -E 'omfwd|target=|@' /etc/rsyslog.conf /etc/rsyslog.d/
		#Just IPs: 		grep -RhoP 'target="\K[^"]+|(?<=@)[^:]+' /etc/rsyslog.conf /etc/rsyslog.d/
		#Or simply the lines: grep -R -n -E 'omfwd|target=|@' /etc/rsyslog.conf /etc/rsyslog.d/
	
		my $szRsyslogSetup = `grep -RhoP 'target="\\K[^"]+|(?<=@)[^:]+' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null`;
		chomp $szRsyslogSetup;
		# Replace multiple destinations/newlines with commas
		$szRsyslogSetup =~ s/\s+/,/g;
		$szRsyslogSetup =~ s/,+$//;
	
		$szRsyslogSetup =~ s/,/^/g;	# change , to ^because comma is field separator
	
		$szStatus .= ",setup:$szRsyslogSetup";
		$json{"rsyslog"} = $szStatus;
	}


	#Check log to db server status
	#************* Assemble the json and send it to DB Servers and store it locally.
	# Handler_read_rnd_next is cumulative for this connection when read through
	# SESSION status. This reports only rows scanned by this unit's own cron DB
	# session, never activity from other units connected to the same DB server.
	my $sthSessionScans = $dbh->prepare("SHOW SESSION STATUS LIKE 'Handler_read_rnd_next'");
	$sthSessionScans->execute();
	if (my $cSessionScans = $sthSessionScans->fetchrow_hashref()) {
		my $nElapsed = time() - ($nTimeStarted // time());
		$nElapsed = 1 if $nElapsed < 1;
		$json{"dbScan"} = int((($cSessionScans->{"Value"} // 0) + 0) / $nElapsed);
	}
	$sthSessionScans->finish();

	# The unit's problems, found once here: the Gatekeeper pages show this list
	# and the operations agent opens a case for each red one (status_issues.pm).
	$json{"issues"} = status_issues(\%json);

	# The local Gatekeeper always sees SSH control gaps. Outside demo mode they
	# stay on the unit and are not sent to DB servers.
	my $cLocalJson = encode_json(\%json);
	# Keep a small, root-only handoff for the local operations worker. It lets
	# Ollama assess the same package/logging findings shown in Gatekeeper without
	# copying the full node report (which may contain unrelated private fields).
	my $observationDir = "/var/lib/tarasec";
	if (!-d $observationDir) { mkdir($observationDir, 0750); }
	my @observationDirStat = stat($observationDir);
	if (@observationDirStat && $observationDirStat[4] == 0 && !($observationDirStat[2] & 0022)) {
		my %observation = (
			checked_at => time(),
			role => $json{"role"},
			updates => $json{"updates"},
			rsyslog => $json{"rsyslog"},
			globalDb1ip => $cSetup->{"Db1"},
			# Red problems here become status:<key> cases (operations_issues.py).
			issues => $json{"issues"},
		);
		my $observationPath = "$observationDir/operations-observations.json";
		my $observationTemp = "$observationPath.$$.tmp";
		if (open(my $fhObservation, ">", $observationTemp)) {
			print $fhObservation encode_json(\%observation);
			close($fhObservation);
			chmod(0600, $observationTemp);
			rename($observationTemp, $observationPath);
		}
	}
	delete $json{"sshCtl"} unless statusDeploymentMode() eq "demo";
	my $cJson = encode_json(\%json);
	print "Status: $cJson\n";
	my $szReply;

	# Hotspot registration and its heartbeat use the same central NetBird address.
	if (!$isGlobalDbServer && ($cSetup->{"hotspot"} // 0) == 1) {
		my $central = hotspotStatusServer('/etc/tarasecfw.conf');
		$cSetup->{"Db1"} = "$central:8091" if defined $central;
	}

	for my $i (1 .. 3)
	{
		my $fieldName = "Db$i";
		if (defined $cSetup->{$fieldName}) {
			my $ip = $cSetup->{$fieldName};

			my $bFireAndForget = 0;
			my $bUserAgentPost = 1;
			my $bUseSimpleCurl = 0;

			if ($bFireAndForget) {
				my $sock = IO::Socket::INET->new(
   					PeerAddr => $ip,
   					PeerPort => 80,
   					Proto    => 'tcp',
   					Timeout  => 1,
				);

				if ($sock) {
   					print $sock
       					"POST /script/statusReport.php HTTP/1.0\r\n",
       					"Host: $ip\r\n",
       					"Content-Type: application/json\r\n",
       					"Content-Length: " . length($cJson) . "\r\n\r\n",
       					$cJson;

				    close $sock;   # don't wait for the reply
				}

				print "Status sent to $ip (fire and forget - assuming it's ok)\n";
				$szReply = "ok";	#We don't care about reply.. Assume it's ok
			} 
			
			if ($bUserAgentPost) {
				my $ua = LWP::UserAgent->new(
					# The central status receiver commits a transaction and returns a
					# receipt; a one-second timeout caused healthy heartbeats to be
					# discarded when the DB server was briefly busy.
					timeout => 5,
				);

				my $url = "http://$ip/script/statusReport.php";
				
				my $response = $ua->post(
			    		$url,
   						"Content-Type" => "application/json",
   						Content        => $cJson,
					);

				$szReply = $response->decoded_content;
				upgradeReceipt($response, $i == 1);

				if (!$response->is_success) {
					my $msg = "Status report failed for DB server $ip: "
      					. $response->status_line. "\n".$szReply;
   					addWarningRecord($dbh, $msg);
					print $msg;
				}
			}

			if ($bUseSimpleCurl) {
				my $szUrl = "http://$ip/script/statusReport.php";
				$szReply = `curl -X POST -H 'Content-Type: application/json' --data-binary $cJson $szUrl`;
				print "Reply from curl: $szReply\n\n";

				#my $cUrl = "http://$ip/script/statusReport.php";
				#curl -X POST -H 'Content-Type: application/json' --data-binary '{"nett":0,"cron":1}' \
  				#$ip

				#my $szUrl = "http://$ip/script/statusReport.php?json=".urlencode($cJson);
    			#print "$fieldName, $szUrl\n";
				#$szReply = `wget -q -O - "$szUrl" 2>&1`;
				#print "Reply from wget: $szReply\n"
			}

			#chomp $szReply;
			$szReply =~ s/^\s+|\s+$//g;
			print "Reply: $szReply\n";
			if ($szReply eq "ok")
			{
				print "Able to send status to DB server $ip!\n";
			} else {
				print "***** ERROR ***** Unable to send status to DB server $ip. Reply is $szReply!\n";
			}

		} else
		{
			print "global".$fieldName."ip not set. Skipping.\n";
		}
	}

	$szSQL = "update setup set networkStatus = ?, networkStatusChecked = now()";
	$sthSetup = $dbh->prepare($szSQL) or die "prepare statement failed: $dbh->errstr()";
	# A failed store must not end the minute run: the tasks after this one
	# (DHCP events and the rest) would stop with it on every run.
	if ($sthSetup->execute($cLocalJson)) {
		print "Status stored in setup table\n";
	} else {
		print "***** ERROR ***** Status not stored in setup table (" . length($cLocalJson) . " bytes): " . ($sthSetup->errstr() // "") . "\n";
	}
}

sub check_dhcpEvent {
	my ($conn) = @_;
	my $szSQL = "select dhcpEventId, seenAt, interfaceName, srcIp, inet_ntoa(srcIp) as src, dstIp, inet_ntoa(dstIp) as dst, clientMac, yourIp, inet_ntoa(yourIp) as aYourIp, coalesce(hostname,'') as hostname, vendorClass, dhcpMessageType from dhcpEvent where handled = 0 limit 10";

	my $sth = $conn->prepare($szSQL);
	print "Handling unhandled dhcpEvent records\n";
	$sth->execute() or die "execution failed: $sth->errstr()";
	my $lookup = $conn->prepare("select unitId, ipAddress, inet_ntoa(ipAddress) as ip, coalesce(description,'') as description, hostname from unit where left(mac,6) = UNHEX(?)");
	my $update = $conn->prepare("update dhcpEvent set unitId = ?, handled = b'1' where dhcpEventId = ?");

	#These statments will be initialized if needed...
	my $insert = 0;
	my $updateHostname = 0;
	my $updateIp = 0;
	my $updateUnit = 0;

	while (my $row = $sth->fetchrow_hashref()) {
		my $bUnitUpdated = 0;
		print "Found id: $row->{'dhcpEventId'}: $row->{'src'}, $row->{'dst'}, $row->{'aYourIp'}, $row->{'clientMac'}, $row->{'hostname'}, $row->{'clientMac'}\n";
		my $mac = $row->{clientMac}; 		
		$mac =~ s/://g; 
 		$lookup->execute(uc($mac)) or die "execution failed: $sth->errstr()";
		if (my $unit = $lookup->fetchrow_hashref()) {
			print "   Unit nr $unit->{'unitId'} found: $unit->{'ip'}, $unit->{'description'}, $unit->{'hostname'}\n";
			$update->execute($unit->{'unitId'}, $row->{'dhcpEventId'}) or die "execution failed: $sth->errstr()";

			if ((!defined $unit->{'hostname'} || $unit->{'hostname'} eq "") && $row->{'hostname'} ne "") {
				if (!$updateHostname) {
					$updateHostname = $conn->prepare("update unit set unitType = 'dhcp_client', hostname = ?, lastSeen = now() where unitId = ?");
				}
				$updateHostname->execute($row->{'hostname'}, $unit->{'unitId'}) or die "execution failed: $sth->errstr()";
				$bUnitUpdated = 1;
				print "Hostname changed from $unit->{'hostname'} to $row->{'hostname'}\n";
			} else {
				#print "Hostname was set: $unit->{'hostname'}\n";
			}

			if (!$unit->{'ipAddress'} && $row->{'yourIp'} > 0) {
				if (!$updateIp) {
					$updateIp = $conn->prepare("update unit set unitType = 'dhcp_client', ipAddress = ?, lastSeen = now() where unitId = ?");
				}

				$updateIp->execute($row->{'yourIp'}, $unit->{'unitId'}) or die "execution failed: $sth->errstr()";
				$bUnitUpdated = 1;
				print "IP changed from $unit->{'ipAddress'} to $row->{'yourIp'}\n";
				
			}
			else {
					print "IP was set or not yet available: $unit->{'ip'}\n";
			}

			if (!$bUnitUpdated) {
				#unit->lastSeen is not yet updated... do so.
				if (!$updateUnit) {
					$updateUnit = $conn->prepare("update unit set unitType = 'dhcp_client', lastSeen = now() where unitId = ?");
				}
				$updateUnit->execute($unit->{'unitId'}) or die "execution failed: $sth->errstr()";
			}

		} else {
			if (!$insert) {
				$insert = $conn->prepare("insert into unit (unitType, mac, ipAddress, hostname, lastSeen, dhcpClientId) value ('dhcp_client', UNHEX(?), inet_aton(?), ?, now(), b'0000000')");
			}
			$insert->execute(uc($mac), $row->{'yourIp'}, $row->{'hostname'}) or die "execution failed: $sth->errstr()";
		}
	}
	$lookup->finish;
	$update->finish;
	$sth->finish;

	if ($insert) {
		$insert->finish;
	}

	if ($updateHostname) {
		$updateHostname->finish;
	}

	if ($updateIp) {
		$updateIp->finish;
	}
}



sub register_internal_infection {
	#*** NOTE! taralink is doing similar for records in hackReport table... Should be coordinated. 
	my ($conn, $nUnitId, $nIp) = @_;

	my $szSQL = "select infectionId, unitId, handled, inserted, status from internalInfections where ip = inet_aton(?) and (unitId is null or unitId = ?) order by infectionId desc limit 1";

	my $sth = $conn->prepare($szSQL);
	print "Searching for infection: ip: $nIp, unit id: $nUnitId\n";
	$sth->execute($nIp, $nUnitId) or die "execution failed: $sth->errstr()";
	if (my $row = $sth->fetchrow_hashref()) {
		my $nInfectionId = $row->{'infectionId'};
		print "Infection already registered. ID: $nInfectionId\n";
		my $szSQL = "update internalInfections set unitId = ?, lastSeen = now() where infectionId = ?";
		my $updateSth = $conn->prepare($szSQL);

		if (!defined $updateSth) {
    		die "Prepare failed: " . $conn->errstr;
		}

		$updateSth->execute($nUnitId, $nInfectionId) or die "execution failed: $sth->errstr()";
		$updateSth->finish;
	}
	else
	{
		print "Registering new infection - ip: $nIp, unit id: $nUnitId.\n";
		my $szSQL = "insert into internalInfections (ip, nettmask, status, unitId) values (inet_aton(?), inet_aton('255.255.255.255'), 'firsttime', ?)";
		my $insertSth = $conn->prepare($szSQL);
		$insertSth->execute($nIp, $nUnitId) or die "execution failed: $sth->errstr()";
		$insertSth->finish;
	}	

	$sth->finish;
}

sub print_hashref {
	my ($row) = @_;
    for my $key (keys %$row) {
        my $val = defined $row->{$key} ? $row->{$key} : "NULL";
        print "$key = $val\n";
    }
    print "----\n";
}

sub get_unit_from_conntrack {
    my (%args) = @_;

	my $ct = find_conntrack_entry(
    		proto       => $args{proto},
    		target_ip   => $args{target_ip},
    		target_port => $args{target_port}
		);

	my $nUnitId = 0;

	if ($ct) {
		#NOTE **** MAY OR MAY NOT BE IN SUBNET (subnet if my units called honeypot reporting to me or external if external computer attacked my port that is forwarded to other honeypot) - or variations of the two?
	    print "Real attacker: $ct->{orig_src_ip}:$ct->{orig_src_port}\n";
		
		my $szSQL = "select unitId from unit where ipAddress = inet_aton(?) order by lastSeen desc limit 1";
		my $conn = $args{conn};
		my $sth = $conn->prepare($szSQL);
		$sth->execute($ct->{orig_src_ip}) or die "execution failed: $sth->errstr()";
		if (my $unit = $sth->fetchrow_hashref()) {
			$nUnitId = $unit->{'unitId'};
			print "Found unit in subnet. ID: $nUnitId\n";
		}
		$sth->finish;

		#update internalInfections
		# 260623 - router was registered as an internalInfection.. Only call if $nUnitId was found??
		if ($nUnitId) { 
			register_internal_infection($conn, $nUnitId, $ct->{orig_src_ip});
		}

	} else {
		print "Returning from get_unit_from_conntrack - none found for $args{target_ip}:$args{target_port}\n";
	}

	return $nUnitId;
}

sub getRouterIpOf
{
	my ($cSourceIp) = @_;
	my $conn = getConnection();
	my $szSQL = "SELECT name, ip, inet_ntoa(ip) as aIp, nettmask, inet_ntoa(nettmask) as aNettmask, partnerStatusReceived, BIT_COUNT(nettmask) AS mask_bits FROM partnerRouter R join partner P on P.partnerId = R.partnerId WHERE (inet_aton(?) & nettmask) = (ip & nettmask) ORDER BY mask_bits DESC LIMIT 1";
	my $sth = $conn->prepare($szSQL);
	$sth->execute($cSourceIp) or die "execution failed: $sth->errstr()";
	if (my $rec = $sth->fetchrow_hashref()) {
			return $rec->{'aIp'};
	}

	return "";
}

sub trySendWarningToRouter
{
    my ($row, $conn) = @_;
    my @destinations;
    my $router = getRouterIpOf($row->{'src'});
    push @destinations, $router if $router ne '';
    my $cfg = $conn->selectrow_hashref("select inet_ntoa(globalDb1ip) db1, inet_ntoa(globalDb2ip) db2, inet_ntoa(globalDb3ip) db3 from setup limit 1");
    push @destinations, grep { defined && length && $_ ne '0.0.0.0' } @{$cfg}{qw(db1 db2 db3)};
    my %seen;
    @destinations = grep { !$seen{$_}++ } @destinations;
    return 0 unless @destinations;
    my %params = (
        ip => $row->{'src'}, port => $row->{'src_port'} || 0,
        wt => $row->{'description'} || 'receiver rejection',
        code => receiver_report_category($row->{'service'}, $row->{'description'}),
        severity => defined $row->{'severity'} ? $row->{'severity'} : 7,
    );
    # Associate the full observed connection with its contemporaneous tag.
    # Missing capture is unknown, not a clean/zero tag. Use the event time,
    # not the later cron/report time, so replay cannot masquerade as a new attack.
    my $packet = $conn->selectrow_hashref(
        "select tag,unix_timestamp(coalesce(lastSeen,created)) observedAt from traffic " .
        "where ipFrom=? and portFrom=? and ipTo=? and portTo=? and tag is not null " .
        "and coalesce(lastSeen,created) between date_sub(from_unixtime(?),interval 5 second) " .
        "and date_add(from_unixtime(?),interval 5 second) order by coalesce(lastSeen,created) desc limit 1",
        undef, $row->{'src_ip'}, $row->{'src_port'} || 0, $row->{'dst_ip'}, $row->{'dst_port'} || 0,
        $row->{'eventEpoch'}, $row->{'eventEpoch'});
    if ($packet && defined $packet->{'tag'}) {
        $params{'observed_tag'} = $packet->{'tag'};
        $params{'observed_at'} = $packet->{'observedAt'};
    } elsif ($row->{'eventEpoch'}) {
        $params{'observed_at'} = $row->{'eventEpoch'};
    }
    my $delivered = 1;
    for my $destination (@destinations) {
        my $reply = trim(getUrl("http://$destination/script/report.php", %params));
        if ($reply ne 'ok') {
            warn "Receiver report delivery failed to $destination; keeping event pending\n";
            $delivered = 0;
        }
    }
    return $delivered;
}

sub handle_syslogThreat_record {
	my ($conn, $row) = @_;

    # Also filter historical rows normalized before the event policy update.
    if (!is_receiver_rejection($row->{'service'}, $row->{'description'}, $row->{'is_attack'})) {
        my $sth = $conn->prepare("update syslogThreat set handled=b'1', handling='Informational receiver event' where syslogThreatId=?");
        $sth->execute($row->{'syslogThreatId'});
        $sth->finish();
        return;
    }

	if (! defined $row->{'protocol'} || (lc($row->{'protocol'}) ne "tcp" && lc($row->{'protocol'}) ne 'udp' && lc($row->{'protocol'}) ne 'icmp')) {
		print "Unknown or unspecified protocol (only tcp, udp and ICMP allowed). Skipping...\n";
		my $szSQL = "update syslogThreat set handling = 'Unhandled protocol', handled = b'1' where syslogThreatId = ?";
		my $sth = $conn->prepare($szSQL);
		$sth->execute($row->{syslogThreatId}) or die "execution failed: $sth->errstr()";
		$sth->finish;
		return;
	}

	my $lookup = "src=$row->{'src'} dst=$row->{'dst'} sport=$row->{'src_port'} dport=$row->{'dst_port'}";
	print "About to handle id $row->{'syslogThreatId'} - $lookup\n";

	my $nUnitId = get_unit_from_conntrack(
			conn 		=>$conn,
    		proto       => $row->{'protocol'},
    		target_ip   => $row->{'dst'},
    		target_port => $row->{'dst_port'},
		);

	print "Finishing for syslogThreat ID: $row->{syslogThreatId}\n";

	if ($nUnitId) {
		my $szSQL = "update syslogThreat set unit_id = ?, handled = b'1', handling = 'My unit. Unitid set' where syslogThreatId = ?";
		my $sth = $conn->prepare($szSQL);
		$sth->execute($nUnitId, $row->{syslogThreatId}) or die "execution failed: $sth->errstr()";
		$sth->finish;
		print "Unit found with id $nUnitId. Setting.\n";

		#Mark the unit as seen...

	} else {
		#print "***** WARNING! $row{target_ip}:$args{target_port} not found by conntrack! Because it's external attacking honeypot I'm port forwarding to? (if so, report to global DB server)\n";
		return unless trySendWarningToRouter($row, $conn);

    	print "No conntrack match found.\n";
		my $szSQL = "update syslogThreat set handled = b'1', handling = 'Alien unit: $row->{'dst'}:$row->{'dst_port'}' where syslogThreatId = ?";
		my $sth = $conn->prepare($szSQL);
		$sth->execute($row->{syslogThreatId}) or die "execution failed: $sth->errstr()";
		$sth->finish;
	}

}

sub handle_syslogThreat_table
{
	#finding unitId for records in syslogThreat by calling conntrack... Should probably also put in 
	my ($dbh) = @_;

    # Cron remains a fallback; both paths must hold this same batch lock.
    # Skip, rather than wait behind, another delivery worker.
    mkdir('/run/tarasec', 0755) unless -d '/run/tarasec';
    open(my $deliveryLock, '>>', '/run/tarasec/receiver-reports.lock');
    return unless flock($deliveryLock, LOCK_EX | LOCK_NB);

	my $szSQL = "select t.syslogId, t.syslogThreatId, t.src_ip, inet_ntoa(t.src_ip) as src, t.src_port, t.dst_ip, inet_ntoa(t.dst_ip) as dst, t.dst_port, t.protocol, t.service, t.description, t.severity, CAST(t.is_attack AS UNSIGNED) is_attack, unix_timestamp(l.created) eventEpoch from syslogThreat t join syslog l on l.syslogId=t.syslogId where t.handled is null order by t.syslogThreatId asc limit 100";
	my $sth = $dbh->prepare($szSQL);
	print "\n\nFinding unhandled syslogThreat records.\n";
	$sth->execute() or die "execution failed: $sth->errstr()";
	my @cIDs;
	my $nFound = 0;
	my $nSkipped = 0;

	my @cSkipTraffic = (
    	["10.0.0.255", "10.0.0.4"],
    	["224.0.0.251", "10.0.0.138"],
    	["224.0.0.251", "10.0.0.4"],
		);

	while (my $row = $sth->fetchrow_hashref()) {
		$nFound++;

		my $szLookupIp = $row->{'ipFromA'};

		my $bSkip = 0;

		foreach my $skip (@cSkipTraffic) {
		    my ($a, $b) = @$skip;

		    if (
		        ($a eq $row->{'src'} && $b eq $row->{'dst'}) ||
		        ($b eq $row->{'src'} && $a eq $row->{'dst'})
    				) {
        		$bSkip = 1;
        		last;
    		}
		}

		if (!$bSkip) {
			print_hashref($row);
		}

		if ($bSkip) {
			push @cIDs, $row->{'syslogThreatId'};
			#print "Skipping $row->{'src'} -> $row->{'dst'}\n";
			$nSkipped++;
		} else {
			if (! defined $row->{'service'}) {
				#print "Service field not set for $row->{'syslogThreatId'} - setting to handled.\n";
				push @cIDs, $row->{'syslogThreatId'};
			} else {
				if ($row->{'service'} eq 'cowrie' || $row->{'service'} eq 'ssh') {
					print ("$row->{'service'} threat $row->{'src'}:$row->{'src_port'} -> $row->{'dst'}:$row->{'dst_port'}\n");
					handle_syslogThreat_record($dbh, $row);	#Honeypot events must be reported to the source router
				} else {
					if ($row->{'service'} eq 'iptable' || $row->{'service'} eq 'iptables') {
						print ("iptables found $row->{'src'}:$row->{'src_port'} -> $row->{'dst'}:$row->{'dst_port'} (set to handled)\n");
						handle_syslogThreat_record($dbh, $row);	#Failed delivery remains pending.
					} else {
						print "Unknown record found: $row->{'service'}. Setting to handled.\n";
						push @cIDs, $row->{'syslogThreatId'};
					}
				}
			}
		}
	}

	$sth->finish();	
	$sth = $dbh->prepare("update syslogThreat set handled = b'1' where syslogThreatId = ?");

	foreach my $nId (@cIDs) {
		#print "Handle id $nId\n";
		$sth->execute($nId) or die "execution failed: $sth->errstr()";
	}
	$sth->finish();	
	print "$nFound records handled. $nSkipped records skipped.\n";
}


sub check_start_perl_bg_script
{
	my ($script, $pidfile, $logfile) = @_;

    # Check if already running
    if (-f $pidfile)
    {
        open(my $pf, "<", $pidfile) or die "Cannot read pidfile: $!";
        my $oldpid = <$pf>;
        chomp $oldpid;
        close($pf);

        if ($oldpid && kill(0, $oldpid))
        {
            print "script already running (PID $oldpid)\n";
            return;
        }
        else
        {
            print "Stale pidfile found, removing\n";
            unlink $pidfile;
        }
    }
	else
	{
		print "pidfile not found.\n";
	}

    my $pid = fork();
    die "fork failed: $!" unless defined $pid;

    if ($pid == 0)
    {
        # --- child (daemon) ---
        chdir "/" or die "chdir failed: $!";
        setsid() or die "setsid failed: $!";

        open(STDIN,  "<", "/dev/null") or die $!;
        open(STDOUT, ">>", $logfile) or die $!;
        open(STDERR, ">>", $logfile) or die $!;

        # Write PID file
        open(my $pf, ">", $pidfile) or die "Cannot write pidfile: $!";
        print $pf $$;
        close($pf);

        exec("/usr/bin/perl", $script) or die "exec failed: $!";
    }

    print "Script started (PID $pid)\n";
}

sub start_iptables_monitor
{
#	Used to be started by crontasks.pl. Now running as service... 
#	sudo systemctl status iptables-log-monitor.service --no-pager
#
#	my $script     = "/root/taransvar/perl/iptables_log_monitor.pl";
#	my $pidfile    = "/root/setup/log/iptables_monitor.pid";
#	my $logfile    = "/root/setup/log/iptables_monitor.log";

#	check_start_perl_bg_script($script, $pidfile, $logfile);
}

sub start_local_iptables_monitor
{
	my $script     = "/root/taransvar/perl/log_iptables_drops.pl";
	my $pidfile    = "/root/setup/log/local_iptables_monitor.pid";
	my $logfile    = "/root/setup/log/local_iptables_monitor.log";

	check_start_perl_bg_script($script, $pidfile, $logfile);
}

my $nSecondsToSleepBetweenIterations = 5;
my $nNumberOfWhoIsLookupsPerIteration = 5;	#Increase if too few have owner name in traffic list in http://localhost/index.php?f=traffic

my $nice_timestamp = getNiceTimestamp();
print "\n\n\nStarted: $nice_timestamp\n\n";

my $pSetup = getSetup();

my $dbh = getConnection();
setCronLibDbh($dbh);

# Dedicated delivery has no WHOIS, status collection, pending-wget or startup
# maintenance in its path. Never use the cron "force" mode for this worker.
if ($receiverOnly) {
    $| = 1;
    print "Receiver report worker started (one-second idle interval)\n";
    while (1) {
        handle_syslogThreat_table($dbh);
        sleep 1;
    }
}


# Deployment and diagnostics can publish the newly installed status schema
# immediately without starting the full minute-long cron maintenance cycle.
if (defined($ARGV[0]) && $ARGV[0] eq "status") {
	my $nStatusStarted = time();
	reportStatus($dbh, $nStatusStarted);
	$dbh->disconnect();
	print "Status report sent.\n";
	exit;
}

#if (!$ARGV[0]) {
if (!runningAsCron() && !runningBootCheck())	#Run "sudo perl crontasks.pl whatever_except_cron_and_boot" to run this section. 
{
	#To debug crontasks.pl, best way is to put your code here.... 
	saveWarning("Debugging crontasks.pl or crontab is not set to run crontasks.pl with cron as parameter.");
	#TO DEBUG crontasks.pl, do as follows:
	#- Remove the "#" in front of the saveWarning() and the exit call below (this line + 5?)
	#  That will make crontasks.pl run as cron job exit at this point and place a warning in your dashboard so you don't forget to enable it again
	# - Run crontasks.pl manually with: sudo crontasks.pl sometext
	#  That way you can check any debug code without the cron job distrubing the process.
	#Displays a warning in dashboard so don't forget to disable this code...
	print "********* Running debug tasks...\n";
	#checkDisableSshChange();	#Note! Keep this early to ensure immediate action... 
	#reportStatus($dbh);
	#handle_syslogThreat_table($dbh);
	#logDmesg();		#lib_cron.pm

	#check_dhcpEvent($dbh);	

	#print (networkSetupOk()?"Network set up properly":"Failed to set up network!");
	#checkRequests();
	#startTaraLinkOk();
	#** Now running as service: handleConntrack($dbh);
	#start_process_dhcpdump($pSetup->{"internalNic"});	#NOTE! Just making sure dhcp_capture.pl is running..
	#checkDbVersion($dbh);
	
	#workshopSetup();
	#dhcpServerStatusOk();
	#doKill("taralink");
	#checkWhoIs($dbh, $nNumberOfWhoIsLookupsPerIteration);
	#sendPendingWgets();
	#checkNetworkSetup();
	#startFirewall();
	#dhcpServerStatusOk();
	#setupPortForwarding();
	#print "***** System ".(systemBooted()?"booted since last run.":"did NOT boot since last run.")."\n";
	#startTaraSystemsOk();	
	
	#if (!networkSetupOk()) {
	#	print "************ NETWORK SETUP NOT OK. ABORTING ************\n";
	#} else {
	#	print "******* Network setup ok *************\n";
	#}
	
	print "Finishing debugging code.. To run as crontasks.pl would, add \"cron\" as parameter\n";
	exit;
}

my $nTimeStarted = time();
#my $szSysRoot = "/root/setup";
#my $szLogRoot = $szSysRoot."/log/";
#my $szLogFile = $szSysRoot."/log/log.txt"; 

my $nWaitNMinutesBeforeDoingAnything = 1;

if (uptime() < $nWaitNMinutesBeforeDoingAnything * 60) {
	exit;
}

if (0) #NO LONGER DO THIS HERE... Handled by by startup.pl 
#if (systemBootedMinutesAgo(1) || runningBootCheck())	#Run "sudo perl crontasks.pl boot" to run this section.
{
	addWarningRecord($dbh, "System boot discovered. Running diagnostics.");

	if (!networkSetupOk()) {	#lib_net.pl
		my $szMsg = "************ NETWORK SETUP NOT OK ************"; 
		saveWarning($szMsg);
		print "$szMsg\n";
	} else {
		print "******* Network setup ok *************\n";
	}
	
	print "Finished boot taks.... Exiting to wait for next run to do other tasks.\n";
	exit;
}

 #my ($sec,$min,$hour,$mday,$mon,$year,$wday,$yday,$isdst)=localtime(time);
 #   my $nice_timestamp = sprintf ( "%04d%02d%02d-%02d:%02d:%02d", $year+1900,$mon+1,$mday,$hour,$min,$sec);

checkRequests();	#See lib_cron.pm 	check setup.requestReboot  (Set from hotspot setup menu choice)	
createDirectories();
#fixDevicesOldWay(); - 260311 - Don't do this... it messed up good setup when there's multiple NICs
updateGlobalDemo(); #NOTE! Not reflecting the new code where each user may have individual demo setup (not yet working properly)
print "Starting workshopSetup()\n";
workshopSetup();	#If workshopId is set in dashboard setup, it will register other computers with same workshopId as partners.
start_iptables_monitor();	#Check if iptables_log_monitor.pl is already running. If not, starts it
start_local_iptables_monitor();
# Optional cleanup must not interrupt the minute status report.
eval { logDmesg(); 1 } or warn "Kernel log cleanup failed: $@";
# A standardized service owns both processes, including intentional stops.
# Do not revive the legacy launcher from cron while systemd is managing them.
my $systemdTaralink = -e "/etc/tarasec/taralink-managed-by-systemd" ||
    -f "/etc/systemd/system/taralink.service" ||
    -f "/run/systemd/system/taralink.service" ||
    -f "/usr/lib/systemd/system/taralink.service" ||
    -f "/lib/systemd/system/taralink.service";
startTaraSystemsOk() unless $systemdTaralink;

print "Starting start_process_dhcpdump()\n";
if (defined $pSetup->{"internalNic"})		#NOTE! This is not tested!!!
{
	start_process_dhcpdump($pSetup->{"internalNic"});	#NOTE! Just making sure dhcp_capture.pl is running..
} else
{
	print "No internal nic. Dropping dhcp_dump.\n";
}

#Process pending manager/app registration requests.
my $rc = system("/usr/bin/perl", "/root/taransvar/perl/manager_requests.pl");

if ($rc == -1) {
    saveWarning("manager_requests.pl failed to start: $!");
}
elsif ($rc & 127) {
    saveWarning("manager_requests.pl terminated by signal " . ($rc & 127));
}
elsif (($rc >> 8) != 0) {
    saveWarning("manager_requests.pl exited with code " . ($rc >> 8));
}

reportStatus($dbh, $nTimeStarted);

#handleRequestsForDmsg();


#NOTE! Bots need log from targetHost relayed by botHost because it's the one that keeps track on port assignments....
#else {
#	if ($szIam && $szIam eq "bot") {
#		#Should request my ip and port from targetHost and maybe request status from botHost but already getting that...... what else?
#	} else {
#		print "***** WARNING **** iAm field is not set... should be fixed in localhost...\n";
#	}
#}

$| = 1; # Disable output buffering

#Uncomment to debug checkWhoIs()
#checkWhoIs();
#exit;

#Now check if gets here after running approximately 10 seconds..
my $nCount = 0;

while (time() - $nTimeStarted < 52)
{
	#Call script with some parameter do do debugging
	#Enable some warnings here so you remember to enable again...
	#saveWarning("handleConntrack() removed from cron job");

	handle_syslogThreat_table($dbh); # Prompt fallback when the dedicated worker is absent.
	checkDisableSshChange();
	check_dhcpEvent($dbh);	
	#Now running as service: handleConntrack($dbh);	#NOTE! Import port assignments. Import dhcp leases before this..
	checkWhoIs($dbh, $nNumberOfWhoIsLookupsPerIteration);
	sendPendingWgets();


	print "\nWaiting to do repetitive tasks (dmesg capture, whois lookups, ++?). Ctrl-C to break\n";
	sleep $nSecondsToSleepBetweenIterations;
	my $nSecondsSinceStart = time() - $nTimeStarted;
	print "$nSecondsSinceStart seconds.\n";
	$nCount++;
}

$dbh->disconnect;

$nice_timestamp = getNiceTimestamp();

if ($nCount < 5 && $nSecondsToSleepBetweenIterations > 0) {
	print "$nice_timestamp: ****** WARNING crontasks.pl only managed to make $nCount iterations.\nYou may consider to reduce \$nSecondsToSleepBetweenIterations from ".$nSecondsToSleepBetweenIterations."\n";  
} else {
	print "\n$nice_timestamp: Finished! Managed $nCount iterations.\n\n\n";
}
