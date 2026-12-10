#!/usr/bin/perl
# Shadow tagging rules against the policy's acceptance tests
# (tarasec_AI docs/TAGGING_ASSESSMENT_POLICY.md section 15).
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../misc";
use Test::More;
use tagging_shadow qw(load_policy decayed_weight score_subject severity_for ssh_flow_evidence classify_flow);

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

done_testing();
