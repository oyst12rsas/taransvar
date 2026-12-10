#!/usr/bin/perl
# Run misc/tagging_shadow.pl against a real MySQL/MariaDB with synthetic SSH
# traffic. Needs an empty server: TARASEC_TEST_DSN (e.g.
# DBI:mysql:host=127.0.0.1;port=13306), TARASEC_TEST_USER, TARASEC_TEST_PASS.
use strict;
use warnings;
use FindBin;
use Test::More;
use DBI;

my $dsn = $ENV{TARASEC_TEST_DSN} or plan skip_all => 'TARASEC_TEST_DSN not set';
my ($user, $pass) = ($ENV{TARASEC_TEST_USER} // 'root', $ENV{TARASEC_TEST_PASS} // '');
my $root = DBI->connect($dsn, $user, $pass, { RaiseError => 1, PrintError => 0 });
$root->do('DROP DATABASE IF EXISTS tarasec_tagging_test');
$root->do('CREATE DATABASE tarasec_tagging_test');
$root->do('USE tarasec_tagging_test');

# The columns tagging_shadow.pl reads, as in db/taransvar.sql.
$root->do(q{CREATE TABLE traffic (trafficId INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, ipFrom INT UNSIGNED, ipTo INT UNSIGNED,
    portFrom INT UNSIGNED, portTo INT UNSIGNED, created TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, lastSeen TIMESTAMP NULL,
    `count` INT UNSIGNED NOT NULL DEFAULT 1, isLan BIT(1) NOT NULL DEFAULT b'0', tag INT UNSIGNED NULL)});
$root->do(q{CREATE TABLE internalInfections (infectionId INT AUTO_INCREMENT PRIMARY KEY, ip INT UNSIGNED NOT NULL,
    active BIT(1) NOT NULL DEFAULT b'1', severity INT NOT NULL DEFAULT 0)});
$root->do(q{CREATE TABLE hackReport (reportId INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, created TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ip INT UNSIGNED, lastSeen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, severity INT NOT NULL DEFAULT 0)});

# The tables from the numbered migration in install.sql.
open my $fh, '<', "$FindBin::Bin/../misc/install.sql" or die $!;
my $sql = do { local $/; <$fh> };
my ($migration) = $sql =~ /(CREATE TABLE IF NOT EXISTS taggingEvidence.*?CREATE TABLE IF NOT EXISTS taggingShadowScore.*?;)/s
    or die "tagging tables not found in install.sql\n";
$root->do($_) for grep { /\S/ } split /;/, $migration;

my $ins = $root->prepare(q{INSERT INTO traffic (ipFrom, ipTo, portFrom, portTo, created, lastSeen, `count`, isLan)
    VALUES (INET_ATON(?), INET_ATON(?), ?, 22, NOW() - INTERVAL ? SECOND, NOW() - INTERVAL ? SECOND, ?, (? + 0 = 1))});
# Outside source: 12 short connections, then a 6-minute session to the same server.
$ins->execute('203.0.113.9', '192.168.1.10', 40000 + $_, 700 - $_ * 20, 698 - $_ * 20, 12, 0) for 1 .. 12;
$ins->execute('203.0.113.9', '192.168.1.10', 41000, 400, 30, 300, 0);
$ins->execute('203.0.113.9', '192.168.1.10', 41000, 25, 20, 200, 0);   # same session, second row after a quiet minute
# Another outside source: 11 short connections only.
$ins->execute('198.51.100.4', '192.168.1.10', 42000 + $_, 600 - $_ * 15, 599 - $_ * 15, 10, 0) for 1 .. 11;
# Ordinary user: one long session, no burst. And non-SSH noise.
$ins->execute('192.168.1.77', '10.0.0.5', 43000, 1200, 10, 900, 1);
$root->do(q{INSERT INTO traffic (ipFrom, ipTo, portFrom, portTo, `count`) VALUES (INET_ATON('203.0.113.50'), INET_ATON('192.168.1.10'), 5000, 443, 3)});
$root->do(q{INSERT INTO hackReport (ip, severity) VALUES (INET_ATON('198.51.100.4'), 3)});

local $ENV{TARASEC_TAGGING_DSN} = "$dsn;database=tarasec_tagging_test";
local $ENV{TARASEC_TAGGING_USER} = $user;
local $ENV{TARASEC_TAGGING_PASS} = $pass;
# This node's own sshd: 12 failed logins with 2 usernames, then one success.
# A file stands in for the journal, so the test never reads the host's.
my $sshd_log = "/tmp/tagging_shadow_sshd_$$.log";
open my $log, '>', $sshd_log or die $!;
my $t = time;
printf $log "%d.000001 gw sshd[%d]: Failed password for %s from 198.51.100.66 port %d ssh2\n", $t - 600 + $_ * 30, $_, ($_ % 2 ? 'root' : 'invalid user admin'), 50000 + $_ for 1 .. 12;
printf $log "%d.000001 gw sshd[99]: Accepted password for root from 198.51.100.66 port 51000 ssh2\n", $t - 60;
print $log "$t.000001 gw sshd[98]: pam_unix(sshd:session): session opened for user root\n";
close $log;
local $ENV{TARASEC_TAGGING_SSHD_LOG} = $sshd_log;
my $script = "$FindBin::Bin/../misc/tagging_shadow.pl";

my $dry = `perl $script --dry-run 2>&1`;
like($dry, qr/nothing written/, 'dry run writes nothing');
is($root->selectrow_array('SELECT COUNT(*) FROM taggingEvidence'), 0, 'dry run left the evidence table empty');

my $out = `perl $script 2>&1`;
is($?, 0, 'collect run succeeds') or diag($out);
like($out, qr/no tags changed/, 'run says no tags changed');

my %sev = map { $_->[0] => $_->[1] } @{ $root->selectall_arrayref('SELECT subject, severity FROM taggingShadowScore') };
is($sev{'203.0.113.9'}, 4, 'burst then long session: severity 4 (traffic-pattern cap)');
is($sev{'198.51.100.4'}, 3, 'burst only: severity 3 (notify the owner)');
ok(!exists $sev{'192.168.1.77'}, 'a long session without a burst is not scored');
ok(!exists $sev{'203.0.113.50'}, 'non-SSH traffic is ignored');
is($sev{'198.51.100.66'}, 6, 'sshd: 12 failures then success: severity 6 (login evidence is not capped)');
is_deeply($root->selectcol_arrayref("SELECT evidenceType FROM taggingEvidence WHERE subject = '198.51.100.66' ORDER BY evidenceType"),
    ['login_failure', 'login_success_after_failures'], 'sshd: evidence types');
is($root->selectrow_array("SELECT currentTag FROM taggingShadowScore WHERE subject = '198.51.100.4'"), 3, 'current tag from hackReport is recorded');
is_deeply($root->selectcol_arrayref("SELECT evidenceType FROM taggingEvidence WHERE subject = '203.0.113.9' ORDER BY evidenceType"),
    ['ssh_bruteforce_flows', 'ssh_possible_breach'], 'evidence types for the breach source');

my $count = $root->selectrow_array('SELECT COUNT(*) FROM taggingEvidence');
`perl $script 2>&1`;
is($root->selectrow_array('SELECT COUNT(*) FROM taggingEvidence'), $count, 'a second run in the same window adds no duplicates');

my $report = `perl $script --report 2>&1`;
like($report, qr/203\.0\.113\.9: score [\d.]+, would be severity 4 \(current tag: none\)\s+<- differs/, 'report flags a difference from the current tag');
like($report, qr/possible successful login/, 'report includes the explanation');

# Evidence that has aged out leaves the source clean.
$root->do('UPDATE taggingEvidence SET observedAt = NOW() - INTERVAL 80 DAY');
$root->do('TRUNCATE traffic');
local $ENV{TARASEC_TAGGING_SSHD_LOG} = '/dev/null';
`perl $script 2>&1`;
is($root->selectrow_array("SELECT severity FROM taggingShadowScore WHERE subject = '198.51.100.4'"), 0, 'decayed evidence: source back to 0');

is($root->selectrow_array('SELECT COUNT(*) FROM internalInfections'), 0, 'internalInfections untouched');
unlink $sshd_log;
$root->do('DROP DATABASE tarasec_tagging_test');
done_testing();
