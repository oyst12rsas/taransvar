#!/usr/bin/perl
# Shadow-mode tagging assessment for this gateway.
#
# Reads SSH connections from the local traffic table and this node's own sshd
# log lines from the journal, records evidence and the severity the tagging
# policy WOULD give each source, next to its current tag.
# It never changes a tag, the kernel or any other table: it only writes
# taggingEvidence and taggingShadowScore. See tagging_shadow.pm and
# tarasec_AI docs/TAGGING_ASSESSMENT_POLICY.md.
#
#   tagging_shadow.pl            collect and score (run by tarasec-tagging-shadow.timer)
#   tagging_shadow.pl --report   show scored sources and why
#   tagging_shadow.pl --dry-run  collect and print, write nothing
use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use DBI;
use Digest::SHA qw(sha256_hex);
use JSON::PP qw(encode_json);
use tagging_shadow qw(load_policy score_subject ssh_flow_evidence parse_sshd_line ssh_login_evidence);

my $mode = shift(@ARGV) // '';
die "Usage: tagging_shadow.pl [--report|--dry-run]\n" unless $mode =~ /^(|--report|--dry-run)$/;

my $policy = load_policy("$FindBin::Bin/tagging_policy.json");
if (-r '/etc/tarasec/tagging_policy.json') {
    my $local = load_policy('/etc/tarasec/tagging_policy.json');
    for my $section (keys %$local) {
        next if $section =~ /^_/;
        if (ref $local->{$section} eq 'HASH') {
            $policy->{$section}{$_} = $local->{$section}{$_} for keys %{ $local->{$section} };
        } else {
            $policy->{$section} = $local->{$section};
        }
    }
}

unless ($policy->{enabled} // 1) {
    print "tagging shadow: disabled in /etc/tarasec/tagging_policy.json\n";
    exit 0;
}

my $dbh = connect_db();
for my $table (qw(taggingEvidence taggingShadowScore)) {
    my ($n) = $dbh->selectrow_array(
        'SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?', undef, $table);
    die "Table $table is missing; run the database upgrade first (misc/upgrade_db.pl)\n" unless $n;
}

if ($mode eq '--report') { report(); exit 0; }

my ($now) = $dbh->selectrow_array('SELECT UNIX_TIMESTAMP()');
my $evidence = ssh_flow_evidence(read_ssh_flows(), $policy, $now);
push @$evidence, @{ ssh_login_evidence(read_sshd_events($now), $policy, $now) };

if ($mode eq '--dry-run') {
    print "$_->{type} $_->{subject} weight=$_->{weight}: $_->{explanation}\n" for @$evidence;
    print scalar(@$evidence) . " evidence item(s); nothing written (dry run)\n";
    exit 0;
}

store_evidence($evidence);
my $scored = rescore();
my $days = $policy->{retention}{evidence_days} + 0;
my $purged = $dbh->do('DELETE FROM taggingEvidence WHERE observedAt < NOW() - INTERVAL ? DAY', undef, $days);
printf "tagging shadow: %d new/updated evidence item(s), %d source(s) scored, %d expired item(s) removed; no tags changed\n",
    scalar(@$evidence), $scored, $purged + 0;

sub connect_db {
    if ($ENV{TARASEC_TAGGING_DSN}) {   # tests
        return DBI->connect($ENV{TARASEC_TAGGING_DSN}, $ENV{TARASEC_TAGGING_USER} // 'root', $ENV{TARASEC_TAGGING_PASS} // '',
            { RaiseError => 1, PrintError => 0, AutoCommit => 1 });
    }
    require func;
    my $dbh = func::getConnection();
    $dbh->{RaiseError} = 1;
    $dbh->{PrintError} = 0;
    return $dbh;
}

# One entry per connection. Taralink starts a new row for a tuple after a quiet
# minute, so rows of the same tuple are merged.
sub read_ssh_flows {
    my $cfg = $policy->{ssh_traffic};
    my @ports = grep { /^\d+$/ } @{ $cfg->{ssh_ports} };
    die "No SSH ports configured\n" unless @ports;
    my $minutes = 0;
    $minutes = $_ > $minutes ? $_ : $minutes
        for $cfg->{window_minutes} + $cfg->{breach_burst_lookback_minutes}, $cfg->{retry_window_minutes};
    my ($has_bytes) = $dbh->selectrow_array(
        "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'traffic' AND COLUMN_NAME = 'observedBytes'");
    my $bytes = $has_bytes ? 'IF(SUM(observedBytes IS NULL) > 0, NULL, SUM(observedBytes))' : 'NULL';
    my $in = join(',', ('?') x @ports);
    # Two index-friendly halves (lastSeen, and created for rows never updated)
    # so the 5-minute run reads only recent rows, not the whole table.
    my $rows = $dbh->selectall_arrayref(<<"SQL", { Slice => {} }, @ports, $minutes, @ports, $minutes);
SELECT INET_NTOA(ipFrom) AS src, INET_NTOA(ipTo) AS dst, portFrom AS sport,
       SUM(`count`) AS packets, $bytes AS bytes,
       UNIX_TIMESTAMP(MIN(created)) AS first,
       UNIX_TIMESTAMP(MAX(COALESCE(lastSeen, created))) AS last,
       MAX(isLan + 0) AS lan
FROM (
    SELECT * FROM traffic WHERE portTo IN ($in) AND lastSeen >= NOW() - INTERVAL ? MINUTE
    UNION ALL
    SELECT * FROM traffic WHERE portTo IN ($in) AND lastSeen IS NULL AND created >= NOW() - INTERVAL ? MINUTE
) recent
GROUP BY ipFrom, portFrom, ipTo, portTo
SQL
    return $rows;
}

# This node's own sshd attempts from the journal. TARASEC_TAGGING_SSHD_LOG
# names a file with the same lines instead (tests). A node without journald
# or sshd simply gets no login evidence.
sub read_sshd_events {
    my ($now) = @_;
    my $cfg = $policy->{login};
    return [] unless $cfg->{sshd_journal} // 1;
    my $minutes = $cfg->{window_minutes} > $cfg->{retry_window_minutes} ? $cfg->{window_minutes} : $cfg->{retry_window_minutes};
    my $since = $now - $minutes * 60;
    my $fh;
    if (defined $ENV{TARASEC_TAGGING_SSHD_LOG}) {
        open $fh, '<', $ENV{TARASEC_TAGGING_SSHD_LOG} or die "Cannot read $ENV{TARASEC_TAGGING_SSHD_LOG}: $!\n";
    } elsif (!open $fh, '-|', 'journalctl', '-q', '--no-pager', '-o', 'short-unix', "--since=\@$since",
                    '_COMM=sshd', '_COMM=sshd-session') {
        warn "tagging shadow: cannot run journalctl ($!); no login evidence this run\n";
        return [];
    }
    my @events = grep { $_ && $_->{time} >= $since } map { parse_sshd_line($_) } <$fh>;
    close $fh or warn "tagging shadow: journalctl failed; login evidence may be incomplete\n";
    return \@events;
}

# One evidence row per (source, type, target, policy window). Running every few
# minutes inside the same window updates that row instead of adding another.
sub store_evidence {
    my ($items) = @_;
    my $window = $policy->{ssh_traffic}{window_minutes} * 60;
    my $sth = $dbh->prepare(<<'SQL');
INSERT INTO taggingEvidence
    (evidenceKey, subjectType, subject, evidenceType, target, weight, halfLifeHours, sourceAgent, observedAt, explanation, details)
VALUES (?, 'SourceIP', ?, ?, ?, ?, ?, 'local', FROM_UNIXTIME(?), ?, ?)
ON DUPLICATE KEY UPDATE weight = VALUES(weight), observedAt = VALUES(observedAt),
    explanation = VALUES(explanation), details = VALUES(details)
SQL
    for my $e (@$items) {
        my $bucket = int($e->{observed_at} / $window);
        my $key = sha256_hex(join '|', 'SourceIP', $e->{subject}, $e->{type}, $e->{target} // '', $bucket);
        $sth->execute($key, $e->{subject}, $e->{type}, $e->{target} // '', $e->{weight}, $e->{half_life_hours},
            $e->{observed_at}, substr($e->{explanation}, 0, 500), encode_json($e->{details} || {}));
    }
}

# Recompute every subject with evidence; record the current tag for comparison.
sub rescore {
    my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT subjectType, subject, evidenceType AS type, weight + 0 AS weight, halfLifeHours + 0 AS half_life_hours,
       TIMESTAMPDIFF(SECOND, observedAt, NOW()) / 3600 AS age_hours
FROM taggingEvidence WHERE isDemo = b'0'
SQL
    my %by;
    push @{ $by{"$_->{subjectType}\t$_->{subject}"} }, $_ for @$rows;
    my $upsert = $dbh->prepare(<<'SQL');
INSERT INTO taggingShadowScore (subjectType, subject, score, severity, currentTag, evidenceCount, computedAt)
VALUES (?, ?, ?, ?, ?, ?, NOW())
ON DUPLICATE KEY UPDATE score = VALUES(score), severity = VALUES(severity), currentTag = VALUES(currentTag),
    evidenceCount = VALUES(evidenceCount), computedAt = VALUES(computedAt)
SQL
    for my $key (sort keys %by) {
        my ($type, $subject) = split /\t/, $key;
        my $s = score_subject($by{$key}, $policy);
        $upsert->execute($type, $subject, sprintf('%.2f', $s->{score}), $s->{severity},
            current_tag($subject), scalar @{ $s->{active} });
    }
    # Subjects whose evidence has all expired are clean again.
    $dbh->do(<<'SQL');
UPDATE taggingShadowScore s
LEFT JOIN taggingEvidence e ON e.subjectType = s.subjectType AND e.subject = s.subject
SET s.score = 0, s.severity = 0, s.evidenceCount = 0, s.computedAt = NOW()
WHERE e.evidenceId IS NULL AND s.severity > 0
SQL
    return scalar keys %by;
}

# The tag this gateway currently applies, if any: active internal infection or
# a recent hack report for the address.
sub current_tag {
    my ($ip) = @_;
    my ($internal) = $dbh->selectrow_array(
        "SELECT MAX(severity) FROM internalInfections WHERE ip = INET_ATON(?) AND active = b'1'", undef, $ip);
    my ($reported) = $dbh->selectrow_array(
        'SELECT MAX(severity) FROM hackReport WHERE ip = INET_ATON(?) AND COALESCE(lastSeen, created) >= NOW() - INTERVAL 1 DAY', undef, $ip);
    my @known = grep { defined } $internal, $reported;
    return undef unless @known;
    my ($max) = sort { $b <=> $a } @known;
    return $max;
}

sub report {
    my $scores = $dbh->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT subjectType, subject, score, severity, currentTag, evidenceCount, computedAt
FROM taggingShadowScore WHERE severity > 0 OR evidenceCount > 0
ORDER BY severity DESC, score DESC LIMIT 50
SQL
    print "Shadow mode: the severity the tagging policy WOULD give. No tags are changed.\n\n";
    unless (@$scores) { print "No source has active evidence.\n"; return; }
    my $items = $dbh->prepare(<<'SQL');
SELECT evidenceType, weight, halfLifeHours, observedAt, explanation
FROM taggingEvidence WHERE subjectType = ? AND subject = ? ORDER BY observedAt DESC LIMIT 5
SQL
    for my $s (@$scores) {
        my $current = defined $s->{currentTag} ? $s->{currentTag} : 'none';
        my $flag = (defined $s->{currentTag} ? $s->{currentTag} : 0) == $s->{severity} ? '' : '   <- differs from current tag';
        printf "%s %s: score %.1f, would be severity %d (current tag: %s)%s\n",
            $s->{subjectType}, $s->{subject}, $s->{score}, $s->{severity}, $current, $flag;
        $items->execute($s->{subjectType}, $s->{subject});
        while (my $e = $items->fetchrow_hashref) {
            printf "    %s %s (weight %s, half-life %sh): %s\n",
                $e->{observedAt}, $e->{evidenceType}, $e->{weight} + 0, $e->{halfLifeHours} + 0, $e->{explanation};
        }
    }
}
