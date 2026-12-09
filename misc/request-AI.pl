#!/usr/bin/perl
use lib ('/root/taransvar/perl');

use strict;
use warnings;
use bytes ();
use autodie;
use DBI;
use func;
use LWP::UserAgent;
use JSON;
use Time::HiRes qw(time);
use request_trace qw(new_request_trace);

my $nDaysChecked       = 30;
my $nMinimumIpsVisited = 5;
my $nMaxRowsPerSection = 500;
my $nMaxTimedGroups    = 150;
# Room kept for the evidence rules and output contract appended after the data.
my $nTailReserveBytes  = 4096;
# Unparsed syslog lines were stored with an empty source, which inet_aton turns
# into 255.255.255.255 (or 0.0.0.0). They carry no evidence.
my $szRealSource       = 'src_ip not in (0,4294967295)';

sub read_tarasec_config {
    my %cfg;
    my $file = '/etc/tarasec.conf';
    return \%cfg unless -r $file;
    open(my $fh, '<', $file) or return \%cfg;
    while (my $line = <$fh>) {
        chomp $line;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '' || $line =~ /^#/;
        my ($key,$value) = split(/\s*=\s*/, $line, 2);
        next unless defined $key && defined $value;
        $value =~ s/^(["'])(.*)\1$/$2/;
        $cfg{$key} = $value;
    }
    close($fh);
    return \%cfg;
}

my $aiCfg = read_tarasec_config();
# The whole question must fit the model's context window; Flowise rejects a
# larger one only after it has spent minutes on it.
my $nPromptMaxBytes = $aiCfg->{TARASEC_AI_PROMPT_MAX_BYTES} // 24000;
$nPromptMaxBytes = 24000 unless $nPromptMaxBytes =~ /^\d+$/ && $nPromptMaxBytes >= 8000;
our $szAiUrl = $aiCfg->{TARASEC_FLOWISE_URL} // $aiCfg->{FLOWISE_URL} // '';
our $szAiKey = $aiCfg->{TARASEC_FLOWISE_API_KEY} // $aiCfg->{FLOWISE_API_KEY} // '';
# Flowise reports a too-long question only after ~95 s; wait long enough to
# read its real error. Stays below the unit's TimeoutStartSec=180.
my $nAiTimeout = $aiCfg->{TARASEC_AI_TIMEOUT_SECONDS} // 120;
$nAiTimeout = 120 unless $nAiTimeout =~ /^\d+$/ && $nAiTimeout >= 10 && $nAiTimeout <= 160;
my $szAiStateFile = $ENV{TARASEC_AI_STATE_FILE} || '/var/lib/tarasec/ai-assessment-state.json';
our $nQuestionBytes;

# --- AI call state: a failed call is reported (red dot via crontasks.pl) and
# --- retried with backoff instead of every time the timer or dispatcher fires.
sub ai_state_read {
    my ($path) = @_;
    return {} unless -f $path && (-s $path // 0) <= 16384;
    my $raw = eval { local $/; open(my $fh, '<', $path); my $t = <$fh>; close($fh); $t };
    my $state = eval { decode_json($raw // '') };
    return ref($state) eq 'HASH' ? $state : {};
}

sub ai_state_write {
    my ($path, $state) = @_;
    eval {
        (my $dir = $path) =~ s{/[^/]+$}{};
        mkdir $dir unless length($dir) == 0 || -d $dir;
        open(my $fh, '>', "$path.tmp");
        print $fh encode_json($state);
        close($fh);
        rename("$path.tmp", $path);
        1;
    } or warn "Could not write AI call state $path: $@";
}

# 15 min after the first failure, doubling up to 6 h.
sub ai_retry_delay {
    my ($failures) = @_;
    my $delay = 900 * 2 ** (($failures // 1) - 1);
    return $delay > 21600 ? 21600 : $delay;
}

# A changed AI URL or size limit is a new setup and is tried at once.
sub ai_config_key {
    my ($url, $maxBytes) = @_;
    return join('|', $url // '', $maxBytes // '');
}

sub ai_paused {
    my ($state, $configKey, $now) = @_;
    return 0 unless ($state->{status} // '') eq 'failed';
    return 0 unless ($state->{config} // '') eq $configKey;
    return $now < ($state->{next_attempt} // 0);
}

sub ai_failure_reason {
    my ($error, $questionBytes, $timeout) = @_;
    $error //= '';
    $error =~ s/\s+$//;
    my ($first) = split(/\n/, $error, 2);
    $first //= '';
    my $size = defined $questionBytes ? " ($questionBytes bytes)" : '';
    return "The question$size is longer than the AI model's context; the chatflow cannot read it."
        if $error =~ /context length|exceeds the context|too many tokens|input length/i;
    return "No answer from the AI server within $timeout seconds."
        if $error =~ /read timeout|timed? ?out/i;
    return "Cannot reach the AI server: $first"
        if $error =~ /can't connect|connection refused|no route|name or service not known/i;
    return "The AI answer was not valid JSON."
        if $error =~ /Invalid (Flowise response|AI assessment) JSON|did not contain a text field/;
    return substr($first, 0, 300);
}

sub ai_failed_state {
    my ($previous, $reason, $detail, $configKey, $questionBytes, $now) = @_;
    my $continuing = ($previous->{status} // '') eq 'failed';
    my $failures = ($continuing ? ($previous->{failures} // 0) : 0) + 1;
    return {
        status       => 'failed',
        reason       => $reason,
        detail       => substr($detail // '', 0, 500),
        failures     => $failures,
        first_failed => $continuing ? ($previous->{first_failed} // $now) : $now,
        last_attempt => $now,
        next_attempt => $now + ai_retry_delay($failures),
        question_bytes => $questionBytes,
        config       => $configKey,
    };
}
# --- end AI call state

my $szAiConfigKey = ai_config_key($szAiUrl, $nPromptMaxBytes);
my $aiState = ai_state_read($szAiStateFile);

sub ai_report_failure {
    my ($error) = @_;
    my $now = int(time());
    my $reason = ai_failure_reason($error, $nQuestionBytes, $nAiTimeout);
    my $state = ai_failed_state($aiState, $reason, $error, $szAiConfigKey, $nQuestionBytes, $now);
    ai_state_write($szAiStateFile, $state);
    print STDERR "AI assessment failed ($state->{failures} in a row): $reason\n";
    print STDERR "Detail: $error\n" if length($error // '');
    print STDERR "Reported on the status page; next attempt after ".gmtime($state->{next_attempt})." UTC.\n";
    # Reported and scheduled for a later retry: the run itself is handled.
    exit 0;
}

if (!$ENV{TARASEC_AI_FORCE} && ai_paused($aiState, $szAiConfigKey, time())) {
    print "AI assessment paused after $aiState->{failures} failed call(s): $aiState->{reason}\n".
        "Next attempt after ".gmtime($aiState->{next_attempt})." UTC (TARASEC_AI_FORCE=1 to try now).\n";
    exit 0;
}
ai_report_failure("TARASEC_FLOWISE_URL is not configured in /etc/tarasec.conf") unless length $szAiUrl;
ai_report_failure("TARASEC_FLOWISE_API_KEY is not configured in /etc/tarasec.conf") unless length $szAiKey;

sub sendRequest {
    my ($logs) = @_;
    my $trace = new_request_trace();
    my $request_id = $trace->{request_id};
    my $source_ip = $trace->{source_ip} || 'unknown';
    warn "Flowise request starting request_id=$request_id source_ip=$source_ip\n";
    my $json = encode_json({
        question => $logs,
        request_id => $request_id,
        source_ip => $source_ip,
        chatId => $request_id,
    });
    open(my $out, '>', '/tmp/flowise-request.json');
    print $out $json;
    close($out);
    my $ua = LWP::UserAgent->new(timeout => $nAiTimeout, agent => 'TaraSec-AI/1.3');
    my $response = $ua->post(
        $szAiUrl,
        'Content-Type' => 'application/json',
        'Authorization' => "Bearer $szAiKey",
        'X-Request-ID' => $request_id,
        Content => $json
    );
    unless ($response->is_success) {
        # Flowise puts its real error (e.g. context length) in the body.
        my $body = $response->decoded_content // '';
        my $err = eval { decode_json($body) };
        my $message = ref($err) eq 'HASH' ? ($err->{message} // '') : substr($body, 0, 300);
        $message =~ s/\s+/ /g;
        die "Flowise request $request_id from $source_ip failed: ".$response->status_line.
            (length $message ? " - $message" : '')."\n";
    }
    my $reply = eval { decode_json($response->decoded_content) };
    warn "Flowise request completed request_id=$request_id source_ip=$source_ip".
        (ref($reply) eq 'HASH' && $reply->{chatMessageId} ? " chat_message_id=$reply->{chatMessageId}" : '')."\n";
    return $response;
}

sub csv_value {
    my ($value) = @_;
    return '' unless defined $value;
    $value =~ s/\r?\n/ /g;
    if ($value =~ /[",]/) { $value =~ s/"/""/g; $value = qq{"$value"}; }
    return $value;
}

sub append_rows {
    my ($logs_ref, $sth, $sectionBytes, @columns) = @_;
    my $sectionEnd = defined $sectionBytes ? bytes::length($$logs_ref) + $sectionBytes : undef;
    my ($rows, $omitted) = (0, 0);
    while (my $row = $sth->fetchrow_hashref()) {
        my $line = join(',', map { csv_value($row->{$_}) } @columns)."\n";
        my $end = bytes::length($$logs_ref) + bytes::length($line);
        if ($end + $nTailReserveBytes > $nPromptMaxBytes ||
            (defined $sectionEnd && $end > $sectionEnd)) {
            $omitted++;
            next;
        }
        $$logs_ref .= $line;
        last if ++$rows >= $nMaxRowsPerSection;
    }
    $$logs_ref .= "($omitted more rows omitted: prompt size limit)\n" if $omitted;
    return $rows;
}

sub decodeAiResponse {
    my ($raw) = @_;
    my $outer = eval { decode_json($raw) };
    die "Invalid Flowise response JSON: $@\n" if $@ || ref($outer) ne 'HASH';
    my $json = $outer->{text};
    die "Flowise response did not contain a text field.\n" unless defined $json && length $json;
    $json =~ s/^\s*```(?:json)?\s*//i;
    $json =~ s/\s*```\s*$//;
    my $decoded = eval { decode_json($json) };
    die "Invalid AI assessment JSON: $@\nAI text was:\n$json\n" if $@ || ref($decoded) ne 'HASH';
    return $decoded;
}

sub add_query_section {
    my ($dbh, $logs_ref, $sectionBytes, $title, $header, $sql, $bind, @cols) = @_;
    my $sth = $dbh->prepare($sql) or die "prepare $title failed: ".$dbh->errstr."\n";
    $sth->execute(@$bind) or die "$title failed: ".$sth->errstr."\n";
    $$logs_ref .= "\nRECORDS: $title\n$header\n";
    append_rows($logs_ref, $sth, $sectionBytes, @cols);
    $sth->finish();
}

sub requestAssessment {
    my $dbh = getConnection();
    my $cutoff = $nDaysChecked * 60 * 60 * 24;

    my $logs = "TARASEC SECURITY TELEMETRY FOR INFECTION AND BOTNET ANALYSIS\nPeriod: last $nDaysChecked days.\n\n".
        "IDENTITY CLASSES:\n".
        "1. CUSTOMER/LAN UNIT: identified only by owner_id + unit_id. confirmed_unit_id overrides unit_id.\n".
        "2. TARASEC/NETWORK NODE: an infrastructure address registered in partnerRouter. A node is identified by node_ip and NEVER receives a LAN unit_id.\n".
        "3. UNKNOWN IP OBSERVATION: an address with neither stable unit identity nor registered network-node identity.\n\n".
        "STRICT IDENTITY RULES:\n".
        "- Never put an IP address in unit_id.\n".
        "- Never call a registered network node a unit/device merely because it has no owner_id/unit_id.\n".
        "- Never call an unknown IP a unit.\n".
        "- One customer unit may use several source IPs; several units may share one public IP through NAT.\n".
        "- ownerConfirmedTime plus remoteUnitId is stronger exact-unit evidence.\n\n".
        "ANALYSIS GOALS:\n".
        "1. Identify customer units whose behavior is consistent with infection.\n".
        "2. Identify suspicious or compromised TaraSec/network nodes separately.\n".
        "3. Correlate stable units and, where relevant, nodes into possible botnet/C2 relationships without conflating identity classes.\n".
        "4. Prefer shared unusual endpoints, ports/services, timing, recurrence, independent owners/reports and stable identities.\n".
        "5. State uncertainty and plausible benign explanations.\n";

    # Give each demo section its own share before general evidence can fill the prompt.
    # Unused space remains available to the general sections.
    my $dataBytes = $nPromptMaxBytes - $nTailReserveBytes - bytes::length($logs);
    my $sessionBytes = int($dataBytes / 8);
    my $timedBytes = int($dataBytes / 4);

    # Completed sessions still explain observations inside their original window.
    my $demoTables = $dbh->selectall_arrayref("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('demoSshSession','demoSshSetup','demoSshNodeB')");
    if (@$demoTables == 3) {
        add_query_section($dbh, \$logs, $sessionBytes, 'registered SSH demo sessions (correlation context, not blanket exemptions)',
            'session_id,source_ip,unit_id,state,created,expires,completed,node_a,node_a_port,node_b,node_b_port,node_a_evidence_id,node_b_evidence_id',
            "SELECT s.demoSshSessionId session_id,INET_NTOA(s.sourceIp) source_ip,s.unitId unit_id,s.state,s.created,s.expires,s.completed,INET_NTOA(d.nodeAIp) node_a,d.nodeAPort node_a_port,INET_NTOA(n.ip) node_b,n.port node_b_port,s.nodeAEvidenceId node_a_evidence_id,s.nodeBEvidenceId node_b_evidence_id FROM demoSshSession s JOIN demoSshSetup d ON d.demoSshSetupId=s.demoSshSetupId JOIN demoSshNodeB n ON n.demoSshNodeBId=s.demoSshNodeBId WHERE s.expires>=NOW()-INTERVAL 30 DAY ORDER BY s.created DESC LIMIT $nMaxRowsPerSection",
            [], qw(session_id source_ip unit_id state created expires completed node_a node_a_port node_b node_b_port node_a_evidence_id node_b_evidence_id));
    }
    my $demo5Tables = $dbh->selectall_arrayref("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='demo5Session'");
    if (@$demo5Tables) {
        add_query_section($dbh, \$logs, $sessionBytes, 'registered Demo 5 sessions (network context, not unit identity)',
            'session_id,source_ip,receiver_ip,receiver_port,state,created,expires',
            "SELECT sessionId session_id,INET_NTOA(sourceIp) source_ip,INET_NTOA(receiverIp) receiver_ip,receiverPort receiver_port,state,created,expiresAt expires FROM demo5Session WHERE expiresAt>=NOW()-INTERVAL 30 DAY ORDER BY created DESC LIMIT $nMaxRowsPerSection",
            [], qw(session_id source_ip receiver_ip receiver_port state created expires));
    }
    add_query_section($dbh, \$logs, $timedBytes, 'timed observations for demo correlation (grouped per hour)',
        'owner_id,unit_id,source_ip,dst_ip,dst_port,demo_session_id,hour,events,occurrences,first_seen,last_seen',
        "SELECT owner_id,COALESCE(confirmed_unit_id,unit_id) unit_id,INET_NTOA(src_ip) source_ip,INET_NTOA(dst_ip) dst_ip,dst_port,demoSshSessionId demo_session_id,DATE_FORMAT(COALESCE(lastSeen,created),'%Y-%m-%d %H:00') hour,COUNT(*) events,SUM(`count`) occurrences,MIN(created) first_seen,MAX(COALESCE(lastSeen,created)) last_seen FROM syslogThreat WHERE unix_timestamp(COALESCE(lastSeen,created))>unix_timestamp(now())-? AND $szRealSource GROUP BY owner_id,COALESCE(confirmed_unit_id,unit_id),src_ip,dst_ip,dst_port,demoSshSessionId,hour ORDER BY last_seen DESC LIMIT $nMaxTimedGroups",
        [$cutoff], qw(owner_id unit_id source_ip dst_ip dst_port demo_session_id hour events occurrences first_seen last_seen));

    add_query_section($dbh, \$logs, undef, 'stable unit behavior summary',
        'owner_id,unit_id,observed_source_ips,distinct_targets,distinct_target_ports,distinct_protocols,distinct_services,threat_records,occurrences,max_severity,first_seen,last_seen',
        "select owner_id,coalesce(confirmed_unit_id,unit_id) effective_unit_id,count(distinct src_ip) observed_source_ips,count(distinct dst_ip) distinct_targets,count(distinct dst_port) distinct_target_ports,count(distinct protocol) distinct_protocols,count(distinct service) distinct_services,count(*) threat_records,sum(`count`) occurrences,max(coalesce(severity,0)) max_severity,min(created) first_seen,max(coalesce(lastSeen,created)) last_seen from syslogThreat where unix_timestamp(coalesce(lastSeen,created)) > unix_timestamp(now())-? and owner_id is not null and coalesce(confirmed_unit_id,unit_id) is not null group by owner_id,coalesce(confirmed_unit_id,unit_id) order by occurrences desc limit $nMaxRowsPerSection",
        [$cutoff], qw(owner_id effective_unit_id observed_source_ips distinct_targets distinct_target_ports distinct_protocols distinct_services threat_records occurrences max_severity first_seen last_seen));

    add_query_section($dbh, \$logs, undef, 'stable unit destination fingerprints',
        'owner_id,unit_id,dst_ip,dst_port,protocol,service,occurrences,max_severity,first_seen,last_seen',
        "select owner_id,coalesce(confirmed_unit_id,unit_id) effective_unit_id,inet_ntoa(dst_ip) dst_ip,dst_port,coalesce(protocol,'') protocol,coalesce(service,'') service,sum(`count`) occurrences,max(coalesce(severity,0)) max_severity,min(created) first_seen,max(coalesce(lastSeen,created)) last_seen from syslogThreat where unix_timestamp(coalesce(lastSeen,created)) > unix_timestamp(now())-? and owner_id is not null and coalesce(confirmed_unit_id,unit_id) is not null group by owner_id,coalesce(confirmed_unit_id,unit_id),dst_ip,dst_port,protocol,service order by occurrences desc limit $nMaxRowsPerSection",
        [$cutoff], qw(owner_id effective_unit_id dst_ip dst_port protocol service occurrences max_severity first_seen last_seen));

    add_query_section($dbh, \$logs, undef, 'registered TaraSec/network node behavior',
        'node_ip,distinct_targets,distinct_target_ports,distinct_protocols,distinct_services,threat_records,occurrences,max_severity,first_seen,last_seen',
        "select inet_ntoa(st.src_ip) node_ip,count(distinct st.dst_ip) distinct_targets,count(distinct st.dst_port) distinct_target_ports,count(distinct st.protocol) distinct_protocols,count(distinct st.service) distinct_services,count(*) threat_records,sum(st.`count`) occurrences,max(coalesce(st.severity,0)) max_severity,min(st.created) first_seen,max(coalesce(st.lastSeen,st.created)) last_seen from syslogThreat st join partnerRouter pr on pr.ip=st.src_ip where unix_timestamp(coalesce(st.lastSeen,st.created)) > unix_timestamp(now())-? and (st.owner_id is null or coalesce(st.confirmed_unit_id,st.unit_id) is null) group by st.src_ip order by occurrences desc limit $nMaxRowsPerSection",
        [$cutoff], qw(node_ip distinct_targets distinct_target_ports distinct_protocols distinct_services threat_records occurrences max_severity first_seen last_seen));

    add_query_section($dbh, \$logs, undef, 'destinations independently contacted by multiple known units',
        'dst_ip,dst_port,protocol,service,distinct_units,distinct_owners,occurrences,max_severity,unit_keys,first_seen,last_seen',
        "select inet_ntoa(dst_ip) dst_ip,dst_port,coalesce(protocol,'') protocol,coalesce(service,'') service,count(distinct concat(owner_id,':',coalesce(confirmed_unit_id,unit_id))) distinct_units,count(distinct owner_id) distinct_owners,sum(`count`) occurrences,max(coalesce(severity,0)) max_severity,group_concat(distinct concat(owner_id,':',coalesce(confirmed_unit_id,unit_id)) order by owner_id separator '|') unit_keys,min(created) first_seen,max(coalesce(lastSeen,created)) last_seen from syslogThreat where unix_timestamp(coalesce(lastSeen,created)) > unix_timestamp(now())-? and owner_id is not null and coalesce(confirmed_unit_id,unit_id) is not null group by dst_ip,dst_port,protocol,service having count(distinct concat(owner_id,':',coalesce(confirmed_unit_id,unit_id)))>=2 order by distinct_owners desc,distinct_units desc,occurrences desc limit $nMaxRowsPerSection",
        [$cutoff], qw(dst_ip dst_port protocol service distinct_units distinct_owners occurrences max_severity unit_keys first_seen last_seen));

    add_query_section($dbh, \$logs, undef, 'owner-confirmed exact-unit hack report corroboration',
        'owner_id,unit_id,reports,reporting_networks,distinct_source_ports,max_severity,categories,first_seen,last_seen',
        "select ipOwnerId owner_id,remoteUnitId unit_id,sum(coalesce(`count`,1)) reports,count(distinct partnerIp) reporting_networks,count(distinct port) distinct_source_ports,max(coalesce(severity,0)) max_severity,coalesce(hrCategory,'other') categories,min(created) first_seen,max(coalesce(lastSeen,created)) last_seen from hackReport where unix_timestamp(coalesce(lastSeen,created)) > unix_timestamp(now())-? and ownerConfirmedTime is not null and ipOwnerId is not null and remoteUnitId is not null group by ipOwnerId,remoteUnitId,coalesce(hrCategory,'other') order by reporting_networks desc,reports desc limit $nMaxRowsPerSection",
        [$cutoff], qw(owner_id unit_id reports reporting_networks distinct_source_ports max_severity categories first_seen last_seen));

    add_query_section($dbh, \$logs, undef, 'unknown IP-only observations (lower-confidence identity evidence)',
        'source_ip,distinct_targets,threat_records,occurrences,max_severity',
        "select inet_ntoa(st.src_ip) source_ip,count(distinct st.dst_ip) distinct_targets,count(*) threat_records,sum(st.`count`) occurrences,max(coalesce(st.severity,0)) max_severity from syslogThreat st left join partnerRouter pr on pr.ip=st.src_ip where unix_timestamp(coalesce(st.lastSeen,st.created)) > unix_timestamp(now())-? and (st.owner_id is null or coalesce(st.confirmed_unit_id,st.unit_id) is null) and pr.ip is null and st.$szRealSource group by st.src_ip having count(distinct st.dst_ip)>=? order by distinct_targets desc limit $nMaxRowsPerSection",
        [$cutoff,$nMinimumIpsVisited], qw(source_ip distinct_targets threat_records occurrences max_severity));

    $logs .= "\nEVIDENCE RULES: Probing alone does not establish malicious intent. Consider authorised scanning and maintenance. Existing severity is not independent proof; demo reports must not corroborate real infection.\n";
    $logs .= "\nDEMO RULES: Expected probes matching a registered demo's identity, endpoint and time window are test activity, not evidence of compromise. Explain the matching demo/session. A shared source IP or aggregate totals alone cannot establish a match. Preserve unexplained/out-of-window activity and real_infection_detected findings; state uncertainty if exact correlation is missing.\n";

    $dbh->disconnect();

    $logs .= "\nREQUIRED OUTPUT CONTRACT:\n".
        "Return JSON only. Keep the existing top-level event_severity, category, confidence, summary, signals, reasoning, recommended_presumed_infected, owners_id_action, recommended_action and block_ssh fields.\n".
        "ALWAYS also return these arrays, even when empty: unit_assessments, node_assessments, ip_observations, botnet_clusters.\n".
        "unit_assessments items: owner_id, unit_id, confidence, severity, category, summary, evidence. Only create these from stable owner_id+unit_id evidence.\n".
        "node_assessments items: node_ip, confidence, severity, category, summary, evidence. Only create these for addresses listed in registered TaraSec/network node behavior.\n".
        "ip_observations items: source_ip, confidence, severity, category, summary, evidence. These are NOT units.\n".
        "botnet_clusters items: candidate_key, confidence, summary, members, evidence. Prefix member identities with unit:owner_id:unit_id or node:node_ip so identity classes are explicit.\n".
        "An IP address may NEVER appear in unit_id. A registered node may NEVER be represented in unit_assessments.\n";

    $nQuestionBytes = bytes::length($logs);
    die sprintf("AI question is %d bytes, over the %d byte limit (TARASEC_AI_PROMPT_MAX_BYTES); not sent\n",
                bytes::length($logs), $nPromptMaxBytes) if bytes::length($logs) > $nPromptMaxBytes;
    my $started = time();
    my $response = sendRequest($logs);
    return ($response, time()-$started);
}

my ($response,$elapsed,$rawResponse,$decoded);
eval {
    ($response,$elapsed)=requestAssessment();
    $rawResponse=$response->decoded_content;
    $decoded=decodeAiResponse($rawResponse);
    1;
} or ai_report_failure($@ || 'unknown error');
print "\nDecoded response:\n$rawResponse\n\n";
print "Summary: ".($decoded->{summary}//'(none)')."\n";
print "Reasoning: ".($decoded->{reasoning}//'(none)')."\n";

my $dbh=getConnection();
my $sth=$dbh->prepare('insert into aiResponse (seconds,response) values (?,?)') or die $dbh->errstr."\n";
$sth->execute(int($elapsed+0.5),$rawResponse) or die $sth->errstr."\n";
$sth->finish();
$dbh->disconnect();

ai_state_write($szAiStateFile, { status => 'ok', last_success => int(time()), config => $szAiConfigKey,
    question_bytes => $nQuestionBytes });
