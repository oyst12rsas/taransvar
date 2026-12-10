#!/usr/bin/perl
# Shadow tagging rules against the policy's acceptance tests
# (tarasec_AI docs/TAGGING_ASSESSMENT_POLICY.md section 15).
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../misc";
use Test::More;
use tagging_shadow qw(load_policy decayed_weight score_subject severity_for ssh_flow_evidence classify_flow
                    parse_sshd_line ssh_login_evidence);

my $policy = load_policy("$FindBin::Bin/../misc/tagging_policy.json");
my $cfg = $policy->{ssh_traffic};
my $now = 1_800_000_000;

sub flow {
    my (%f) = @_;
    return { src => '203.0.113.9', dst => '192.168.1.10', packets => 12, first => $now - 60, last => $now - 58, lan => 0, %f };
}
sub burst {
    my ($n, %f) = @_;
    return map { flow(first => $now - 600 + $_ * 20, last => $now - 598 + $_ * 20, %f) } 1 .. $n;
}
sub types { [sort map { $_->{type} } @{ $_[0] }] }

# Classification.
is(classify_flow(flow(), $cfg), 'short', 'few packets, 2 s: short');
is(classify_flow(flow(packets => 400, first => $now - 900, last => $now - 100), $cfg), 'long', 'many packets, minutes: long');
is(classify_flow(flow(packets => 50, first => $now - 30, last => $now - 5), $cfg), '', 'in between: neither');
{
    my %c = (%$cfg, short_max_bytes => 5000);
    is(classify_flow(flow(bytes => 90_000), \%c), '', 'byte limit known: a big transfer is not short');
    is(classify_flow(flow(bytes => undef), \%c), 'short', 'unknown bytes fall back to packets and time');
}

# 16: 12 short connections from one outside source to one target -> brute force.
my $ev = ssh_flow_evidence([burst(12)], $policy, $now);
is_deeply(types($ev), ['ssh_bruteforce_flows'], '16: burst gives ssh_bruteforce_flows');
like($ev->[0]{explanation}, qr/12 short SSH connections/, '16: explanation states the count');
is($ev->[0]{weight}, $policy->{weights}{ssh_bruteforce_flows}, '16: outside source at full weight');
is(scalar @{ ssh_flow_evidence([burst(9)], $policy, $now) }, 0, 'below the threshold: no evidence');

# 17: burst then one long session to the same target -> possible breach.
my $long = flow(packets => 600, first => $now - 300, last => $now - 20);
$ev = ssh_flow_evidence([burst(12), $long], $policy, $now);
is_deeply(types($ev), ['ssh_bruteforce_flows', 'ssh_possible_breach'], '17: burst + long session gives possible breach');
my ($breach) = grep { $_->{type} eq 'ssh_possible_breach' } @$ev;
like($breach->{explanation}, qr/Notify the owner/, '17: explanation asks to notify the target owner');

# 18: one long session with no burst -> nothing.
is(scalar @{ ssh_flow_evidence([$long], $policy, $now) }, 0, '18: long session alone gives no evidence');

# A long session to a DIFFERENT target than the burst is not a breach.
$ev = ssh_flow_evidence([burst(12), flow(%$long, dst => '192.168.1.99')], $policy, $now);
is_deeply(types($ev), ['ssh_bruteforce_flows'], 'burst to one target + session to another: no breach');

# Spraying: short connections to 5 targets.
$ev = ssh_flow_evidence([map { flow(dst => "192.168.1.$_", first => $now - 100 - $_, last => $now - 99 - $_) } 1 .. 5], $policy, $now);
is_deeply(types($ev), ['scan_activity'], 'five targets gives scan_activity');

# 19: regular short connections from a LAN device -> regular retry, low weight.
my @retry = map { flow(src => '192.168.1.50', dst => '10.1.1.1', lan => 1, first => $now - 3000 + $_ * 300, last => $now - 2998 + $_ * 300) } 0 .. 8;
$ev = ssh_flow_evidence(\@retry, $policy, $now);
is_deeply(types($ev), ['ssh_regular_retry'], '19: regular LAN retries give ssh_regular_retry');
like($ev->[0]{explanation}, qr/every ~300s/, '19: interval in explanation');
{
    my %p = (%$policy, ssh_traffic => { %$cfg, allowlist => [{ source => '192.168.1.50', target => '10.1.1.1' }] });
    is(scalar @{ ssh_flow_evidence(\@retry, \%p, $now) }, 0, '19: allowlisted pair gives no evidence');
}
my @irregular = map { flow(src => '192.168.1.50', dst => '10.1.1.1', lan => 1, first => $now - $_, last => $now - $_ + 2) } (3000, 2900, 1200, 1100, 100);
is(scalar @{ ssh_flow_evidence(\@irregular, $policy, $now) }, 0, 'irregular LAN connections are not called retries');

# LAN source brute force counts at reduced weight.
$ev = ssh_flow_evidence([burst(12, src => '192.168.1.60', lan => 1)], $policy, $now);
is($ev->[0]{weight}, $policy->{weights}{ssh_bruteforce_flows} * $cfg->{lan_source_weight_factor}, 'LAN source at reduced weight');

# 20: traffic-pattern evidence alone is capped at severity 4.
my @many = map { { type => 'ssh_possible_breach', weight => 55, half_life_hours => 168, age_hours => 0 } } 1 .. 3;
my $s = score_subject(\@many, $policy);
is($s->{score}, 100, '20: score capped at 100');
is($s->{severity}, 4, '20: traffic-pattern evidence alone stops at severity 4');
$s = score_subject([@many, { type => 'malware_signature', weight => 40, half_life_hours => 720, age_hours => 0 }], $policy);
is($s->{severity}, 6, '20: with another evidence type the cap no longer applies');

# 12: no new events -> score decays by half-life and severity drops.
is(decayed_weight(40, 24, 24), 20, '12: one half-life halves the weight');
my $item = { type => 'ssh_bruteforce_flows', weight => 40, half_life_hours => 24 };
is(score_subject([{ %$item, age_hours => 0 }], $policy)->{severity}, 3, '12: fresh brute force: severity 3 (notify)');
is(score_subject([{ %$item, age_hours => 24 }], $policy)->{severity}, 2, '12: after 24 h: severity 2');
is(score_subject([{ %$item, age_hours => 24 * 6 }], $policy)->{severity}, 0, '12: after 6 days: clean');
is(scalar @{ score_subject([{ %$item, age_hours => 24 * 6 }], $policy)->{active} }, 0, '12: expired evidence stops contributing');

# Severity bands.
is(severity_for(9.9, $policy->{scoring}{severity_bands}), 0, 'band: 9.9 is clean');
is(severity_for(85, $policy->{scoring}{severity_bands}), 6, 'band: 85 is severity 6');

# Login evidence from this node's own sshd (policy 6.2, 6.3, 6.5).
my $out = '203.0.113.77';
sub sshd { my ($ago, $msg) = @_; parse_sshd_line(sprintf('%d.123456 gw sshd[%d]: %s', $now - $ago, 1000 + $ago, $msg)) }
sub failed { my ($ago, $user, $src) = @_; sshd($ago, "Failed password for $user from " . ($src // $out) . " port " . (50000 + $ago) . " ssh2") }
sub ok_login { my ($ago, $user, $src) = @_; sshd($ago, "Accepted password for $user from " . ($src // $out) . " port 60000 ssh2") }
sub login_ev { ssh_login_evidence([@_], $policy, $now) }
sub sev_of { score_subject([map { { %$_, age_hours => 0 } } @{ $_[0] }], $policy)->{severity} }

is_deeply(parse_sshd_line("1800000000.5 gw sshd[9]: Failed password for invalid user admin from 198.51.100.2 port 4242 ssh2"),
    { time => 1800000000, outcome => 'fail', method => 'password', user => 'admin', src => '198.51.100.2', port => 4242 }, 'parse: failed password, invalid user');
is(parse_sshd_line("1800000000 gw sshd-session[9]: Accepted publickey for ops from 2001:db8::5 port 22 ssh2: ED25519 SHA256:x")->{src}, '2001:db8::5', 'parse: sshd-session, IPv6, success');
is(parse_sshd_line("1800000000 gw sshd[9]: Invalid user  from 198.51.100.2 port 4242")->{user}, '', 'parse: empty username');
ok(!parse_sshd_line("1800000000 gw sshd[9]: Failed publickey for ops from 198.51.100.2 port 4242 ssh2: RSA SHA256:x"), 'parse: public-key failure ignored');
ok(!parse_sshd_line("1800000000 gw sshd[9]: pam_unix(sshd:session): session opened for user ops"), 'parse: other lines ignored');

# Invalid user + Failed password for the same connection is one attempt.
my @dup = (sshd(100, "Invalid user bob from $out port 50100"), failed(100, 'bob'));
is(login_ev(@dup)->[0]{details}{failures}, 1, 'invalid user and failed password on one connection count once');

# 6.2 thresholds.
my $e = login_ev(map { failed(60 * $_, 'root') } 1 .. 3);
is_deeply([$e->[0]{type}, $e->[0]{details}{band}, sev_of($e)], ['login_failure', 'log_only', 0], '3 failures: logged, small evidence');
$e = login_ev(map { failed(60 * $_, 'root') } 1 .. 6);
is_deeply([$e->[0]{details}{band}, sev_of($e)], ['soft', 2], '6 failures: soft tag, severity 2');
$e = login_ev(map { failed(30 * $_, 'root') } 1 .. 12);
is_deeply([$e->[0]{details}{band}, sev_of($e)], ['hard', 5], '12 failures: hard tag, severity 5');
is(scalar @{ login_ev(map { failed(1000 + 30 * $_, 'root') } 1 .. 12) }, 0, 'failures older than the window: no evidence');

# Acceptance test 1: 2 failures then success, same username -> cleared (no evidence).
is(scalar @{ login_ev(failed(300, 'anna'), failed(240, 'anna'), ok_login(200, 'anna')) }, 0, '1: typo then success: no evidence');
is(scalar @{ login_ev(failed(300, 'root'), failed(240, 'root'), ok_login(200, 'anna')) }, 1, '1: failures for another user are not a typo');

# Acceptance test 2: 12 failures then success -> raised, not cleared.
$e = login_ev((map { failed(800 - 30 * $_, 'root') } 1 .. 12), ok_login(100, 'root'));
is_deeply(types($e), ['login_failure', 'login_success_after_failures'], '2: failures then success: raised, not cleared');
like((grep { $_->{type} eq 'login_success_after_failures' } @$e)[0]{explanation}, qr/after 12 failed attempts.*Notify the owner/, '2: explanation asks to notify the owner');
is(sev_of($e), 6, '2: severity 6');

# Acceptance test 3: failures against 5 usernames -> hard tag.
$e = login_ev(map { failed(60 * $_, "user$_") } 1 .. 5);
is_deeply([types($e), sev_of($e)], [['multi_username_attempt'], 5], '3: 5 usernames: multi_username_attempt, severity 5');

# Acceptance test 6: regular retries, one username, one LAN device -> old saved password.
$e = login_ev(map { failed(300 * $_, 'backup', '192.168.1.44') } 0 .. 5);
my ($retry) = grep { $_->{type} eq 'login_regular_retry' } @$e;
ok($retry, '6: regular retries from a LAN device: login_regular_retry');
like($retry->{explanation}, qr/old saved password/, '6: explanation names the likely cause');
is(scalar(grep { $_->{type} eq 'login_regular_retry' } @{ login_ev(map { failed(300 * $_, 'backup') } 0 .. 5) }), 0, '6: not for an outside source');

done_testing();
