package tagging_shadow;
# Shadow-mode tagging assessment: evidence, decay, score and severity.
#
# Implements tarasec_AI docs/TAGGING_ASSESSMENT_POLICY.md (sections 5 and 6.6)
# as plain, deterministic code. Nothing here changes a tag: it only produces
# evidence items and the severity the policy WOULD give, so rules and weights
# can be measured before anything is enforced. No database access here, so the
# rules are testable on their own (tests/tagging_shadow_test.pl).
use strict;
use warnings;
use Exporter 'import';
use JSON::PP qw(decode_json);

our @EXPORT_OK = qw(load_policy decayed_weight score_subject severity_for ssh_flow_evidence classify_flow
                    parse_sshd_line ssh_login_evidence is_private_ipv4);

# Evidence types inferred from traffic patterns alone (section 6.6). A subject
# whose active evidence is only of these types is capped at
# traffic_pattern_only_max_severity.
my %TRAFFIC_PATTERN = map { $_ => 1 } qw(ssh_bruteforce_flows ssh_possible_breach ssh_regular_retry scan_activity);

sub load_policy {
    my ($file) = @_;
    open my $fh, '<', $file or die "Cannot read tagging policy $file: $!\n";
    my $policy = decode_json(do { local $/; <$fh> });
    close $fh;
    return $policy;
}

# Exponential decay (section 5.2).
sub decayed_weight {
    my ($weight, $age_hours, $half_life_hours) = @_;
    return $weight if $age_hours <= 0;
    return $weight * 0.5 ** ($age_hours / $half_life_hours);
}

# Severity from score and the lower bounds of severities 1..6 (section 5.3).
sub severity_for {
    my ($score, $bands) = @_;
    my $severity = 0;
    for my $i (0 .. $#$bands) {
        $severity = $i + 1 if $score >= $bands->[$i];
    }
    return $severity;
}

# $items: [{type, weight, half_life_hours, age_hours}]. Returns
# {score, severity, active => [items with contribution]}.
sub score_subject {
    my ($items, $policy) = @_;
    my $scoring = $policy->{scoring};
    my $min = $scoring->{min_contribution} // 1;
    my ($score, @active) = (0);
    for my $item (@$items) {
        my $c = decayed_weight($item->{weight}, $item->{age_hours}, $item->{half_life_hours});
        next if $c < $min;
        $score += $c;
        push @active, { %$item, contribution => $c };
    }
    $score = $scoring->{max_score} if $score > $scoring->{max_score};
    my $severity = severity_for($score, $scoring->{severity_bands});
    if (@active && !grep { !$TRAFFIC_PATTERN{$_->{type}} } @active) {
        my $cap = $policy->{ssh_traffic}{traffic_pattern_only_max_severity};
        $severity = $cap if $severity > $cap;
    }
    return { score => $score, severity => $severity, active => \@active };
}

# 'short', 'long' or '' for one flow (section 6.6). Byte limits are used only
# when both the limit and the flow's byte count are known.
sub classify_flow {
    my ($flow, $cfg) = @_;
    my $duration = $flow->{last} - $flow->{first};
    my $bytes = $flow->{bytes};
    if ($flow->{packets} <= $cfg->{short_max_packets} && $duration <= $cfg->{short_max_seconds}) {
        return 'short' unless defined $bytes && defined $cfg->{short_max_bytes} && $bytes > $cfg->{short_max_bytes};
    }
    if ($flow->{packets} >= $cfg->{long_min_packets} && $duration >= $cfg->{long_min_seconds}) {
        return 'long' unless defined $bytes && defined $cfg->{long_min_bytes} && $bytes < $cfg->{long_min_bytes};
    }
    return '';
}

# $flows: [{src, dst, sport, packets, bytes, first, last, lan}] for the SSH
# ports, one entry per connection, times in epoch seconds. $now in epoch
# seconds. Returns evidence items:
#   {subject, type, target, weight, half_life_hours, observed_at, explanation, details}
sub ssh_flow_evidence {
    my ($flows, $policy, $now) = @_;
    my $cfg = $policy->{ssh_traffic};
    my $weights = $policy->{weights};
    my $half = $policy->{scoring}{half_life_hours};
    my %allow = map { ($_->{source} // '') . '>' . ($_->{target} // '') => 1 } @{ $cfg->{allowlist} || [] };
    my $window = $cfg->{window_minutes} * 60;
    my (%by_src, @evidence);

    for my $f (@$flows) {
        next if $allow{"$f->{src}>$f->{dst}"};
        $f->{class} = classify_flow($f, $cfg);
        push @{ $by_src{$f->{src}} }, $f;
    }

    my $item = sub {
        my ($src, $type, $target, $lan, $observed, $explanation, $details) = @_;
        my $weight = $weights->{$type};
        $weight *= $cfg->{lan_source_weight_factor} if $lan && $type ne 'ssh_regular_retry';
        push @evidence, {
            subject => $src, type => $type, target => $target, weight => $weight,
            half_life_hours => $half->{$type}, observed_at => $observed,
            explanation => $explanation, details => $details,
        };
    };

    for my $src (sort keys %by_src) {
        my @flows = sort { $a->{first} <=> $b->{first} } @{ $by_src{$src} };
        my $lan = $flows[0]{lan} ? 1 : 0;
        my $who = $lan ? 'LAN source' : 'Source';
        my @recent_short = grep { $_->{class} eq 'short' && $_->{first} >= $now - $window } @flows;

        # Brute force: many short connections to one target.
        my %short_by_dst;
        push @{ $short_by_dst{$_->{dst}} }, $_ for @recent_short;
        for my $dst (sort keys %short_by_dst) {
            my $n = @{ $short_by_dst{$dst} };
            next if $n < $cfg->{bruteforce_min_short};
            $item->($src, 'ssh_bruteforce_flows', $dst, $lan, $short_by_dst{$dst}[-1]{first},
                "$who $src made $n short SSH connections to $dst within $cfg->{window_minutes} min (typical of rejected logins or password guessing).",
                { short_connections => $n });
        }

        # Spraying or scanning: short connections to many targets.
        my $targets = keys %short_by_dst;
        if ($targets >= $cfg->{spray_min_targets}) {
            $item->($src, 'scan_activity', '', $lan, $recent_short[-1]{first},
                "$who $src made short SSH connections to $targets different targets within $cfg->{window_minutes} min (scanning or password spraying).",
                { distinct_targets => $targets, short_connections => scalar @recent_short });
        }

        # Possible breach: a long session right after a burst to the same target.
        my $lookback = $cfg->{breach_burst_lookback_minutes} * 60;
        for my $long (grep { $_->{class} eq 'long' && $_->{last} >= $now - $window } @flows) {
            my $burst = grep {
                $_->{class} eq 'short' && $_->{dst} eq $long->{dst}
                && $_->{first} < $long->{first} && $_->{first} >= $long->{first} - $lookback
            } @flows;
            next if $burst < $cfg->{bruteforce_min_short};
            my $minutes = int(($long->{last} - $long->{first}) / 60);
            $item->($src, 'ssh_possible_breach', $long->{dst}, $lan, $long->{first},
                "$who $src opened a long SSH session ($minutes min, $long->{packets} packets) to $long->{dst} right after $burst short connections: possible successful login after password guessing. Notify the owner of $long->{dst}.",
                { burst_short_connections => $burst, session_seconds => $long->{last} - $long->{first}, session_packets => $long->{packets} });
        }

        # Regular retries from a LAN device: the common innocent cause (6.5).
        next unless $lan;
        my $retry_window = $cfg->{retry_window_minutes} * 60;
        my %retry_by_dst;
        push @{ $retry_by_dst{$_->{dst}} }, $_
            for grep { $_->{class} eq 'short' && $_->{first} >= $now - $retry_window } @flows;
        for my $dst (sort keys %retry_by_dst) {
            my @starts = map { $_->{first} } @{ $retry_by_dst{$dst} };
            next if @starts < $cfg->{retry_min_connections};
            my $every = regular_interval(\@starts, $cfg->{retry_max_interval_variation}) or next;
            $item->($src, 'ssh_regular_retry', $dst, $lan, $starts[-1],
                "LAN source $src connects to $dst over SSH every ~${every}s with short connections: likely a background job or a client with an old saved key or password.",
                { connections => scalar @starts, interval_seconds => $every });
        }
    }
    return \@evidence;
}

# Mean gap (rounded seconds) if the sorted times come at regular intervals,
# else undef.
sub regular_interval {
    my ($times, $max_variation) = @_;
    return undef if @$times < 2;
    my @gaps = map { $times->[$_] - $times->[$_ - 1] } 1 .. $#$times;
    my $mean = 0; $mean += $_ for @gaps; $mean /= @gaps;
    return undef if $mean <= 0;
    my $var = 0; $var += ($_ - $mean) ** 2 for @gaps; $var /= @gaps;
    return undef if sqrt($var) / $mean > $max_variation;
    return int($mean + 0.5) || 1;
}

sub is_private_ipv4 {
    my ($ip) = @_;
    return 0 unless $ip =~ /^(\d+)\.(\d+)\.\d+\.\d+$/;
    return $1 == 10 || ($1 == 172 && $2 >= 16 && $2 <= 31) || ($1 == 192 && $2 == 168);
}

# One line of `journalctl -o short-unix` for sshd: "EPOCH[.frac] host sshd[pid]: message".
# Returns {time, outcome => fail|invalid|success, user, src, port, method} or undef.
# Public-key failures are ignored: clients routinely offer several keys.
sub parse_sshd_line {
    my ($line) = @_;
    my ($time, $msg) = $line =~ /^(\d+)(?:\.\d+)?\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+(.*?)\s*$/ or return undef;
    my $ip = qr/[0-9A-Fa-f:.]+/;
    if ($msg =~ /^Failed (password|keyboard-interactive\/pam) for (?:invalid user )?(.*?) from ($ip) port (\d+)/) {
        return { time => $time, outcome => 'fail', method => $1, user => $2, src => $3, port => $4 };
    }
    if ($msg =~ /^Invalid user (.*?) from ($ip) port (\d+)/) {
        return { time => $time, outcome => 'invalid', user => $1, src => $2, port => $3 };
    }
    if ($msg =~ /^Accepted (\S+) for (.*?) from ($ip) port (\d+)/) {
        return { time => $time, outcome => 'success', method => $1, user => $2, src => $3, port => $4 };
    }
    return undef;
}

# Login evidence from this node's own sshd (policy sections 6.2, 6.3 and 6.5).
# $events from parse_sshd_line; $is_lan an optional code ref (default:
# private IPv4). Returns evidence items like ssh_flow_evidence. Each failed
# attempt counts once: an "Invalid user" line counts only when the same
# connection logged no "Failed ..." line.
sub ssh_login_evidence {
    my ($events, $policy, $now, $is_lan) = @_;
    $is_lan ||= \&is_private_ipv4;
    my $cfg = $policy->{login};
    my $weights = $policy->{weights};
    my $half = $policy->{scoring}{half_life_hours};
    my $window = $cfg->{window_minutes} * 60;
    my (%failed_conn, %by_src, @evidence);
    $failed_conn{"$_->{src}|$_->{port}"} = 1 for grep { $_->{outcome} eq 'fail' } @$events;
    for my $e (sort { $a->{time} <=> $b->{time} } @$events) {
        next if $e->{outcome} eq 'invalid' && $failed_conn{"$e->{src}|$e->{port}"};
        push @{ $by_src{$e->{src}} }, $e;
    }
    my $item = sub {
        my ($src, $type, $weight, $observed, $explanation, $details) = @_;
        push @evidence, {
            subject => $src, type => $type, target => 'sshd', weight => $weight,
            half_life_hours => $half->{$type}, observed_at => $observed,
            explanation => $explanation, details => $details,
        };
    };
    my $list = sub { my %u = map { $_ => 1 } @_; my @u = sort keys %u; join(', ', map { "'$_'" } @u[0 .. ($#u < 4 ? $#u : 4)]) . (@u > 5 ? ', ...' : '') };

    for my $src (sort keys %by_src) {
        my @all = @{ $by_src{$src} };
        my $lan = $is_lan->($src) ? 1 : 0;
        my $who = $lan ? 'LAN source' : 'Source';
        my @fails = grep { $_->{outcome} ne 'success' && $_->{time} >= $now - $window } @all;
        my @succ = grep { $_->{outcome} eq 'success' && $_->{time} >= $now - $window } @all;
        my %users = map { $_->{user} => 1 } @fails;
        my $n = @fails;
        my $nu = keys %users;

        if (@succ) {
            my $s = $succ[-1];
            my @before = grep { $_->{time} <= $s->{time} } @fails;
            if (@before >= $cfg->{soft_tag_failures}) {
                # 6.3: many failures, then success: possible breach, never a clear.
                $item->($src, 'login_success_after_failures', $weights->{login_success_after_failures}, $s->{time},
                    "$who $src logged in to this node's sshd as '$s->{user}' ($s->{method}) after " . scalar(@before)
                    . " failed attempts within $cfg->{window_minutes} min: possible successful password guessing. Notify the owner; require MFA or step-up.",
                    { failures_before => scalar @before, user => $s->{user}, method => $s->{method} });
            } elsif (@before && @before == $n && @before <= $cfg->{typo_autoclear_max_failures}
                     && !grep { $_->{user} ne $s->{user} } @before) {
                # 6.3: a few failures, then success, same username: a typo. No evidence.
                next;
            }
        }

        if ($nu > $cfg->{hard_tag_distinct_usernames}) {
            $item->($src, 'multi_username_attempt', $weights->{multi_username_attempt}, $fails[-1]{time},
                "$who $src failed SSH logins on this node with $nu different usernames ($list->(keys %users)) within $cfg->{window_minutes} min: credential stuffing. Hard tag; automatic clearing refused.",
                { failures => $n, distinct_usernames => $nu });
        } elsif ($n) {
            my ($band, $what) = $n >= $cfg->{hard_tag_failures} ? ('hard', 'hard tag; app clearance required')
                              : $n >= $cfg->{soft_tag_failures} ? ('soft', 'soft tag that decays')
                              : ('log_only', 'logged only');
            $item->($src, 'login_failure', $weights->{"login_failure_$band"}, $fails[-1]{time},
                "$who $src had $n failed SSH login(s) on this node as $list->(keys %users) within $cfg->{window_minutes} min: $what.",
                { failures => $n, distinct_usernames => $nu, band => $band });
        }

        # 6.5: the common innocent cause, a LAN device retrying an old saved
        # password at regular intervals with one username.
        next unless $lan;
        my @retry = grep { $_->{outcome} ne 'success' && $_->{time} >= $now - $cfg->{retry_window_minutes} * 60 } @all;
        next if @retry < $cfg->{retry_min_failures};
        my %ru = map { $_->{user} => 1 } @retry;
        next if keys %ru != 1;
        my $every = regular_interval([map { $_->{time} } @retry], $cfg->{retry_max_interval_variation}) or next;
        my ($user) = keys %ru;
        $item->($src, 'login_regular_retry', $weights->{login_regular_retry}, $retry[-1]{time},
            "LAN source $src fails SSH login on this node as '$user' every ~${every}s: likely a device or app with an old saved password. Tell the user which device to fix.",
            { failures => scalar @retry, interval_seconds => $every, user => $user });
    }
    return \@evidence;
}

1;
