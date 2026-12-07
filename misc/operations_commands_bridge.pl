#!/usr/bin/perl
# Root-local persistence for operations command approvals. Never executes commands.
# Input (stdin JSON): worker-side changes. Output: the DB's current rules and open asks.
# The worker treats everything returned here as untrusted and checks it against its
# own root-only record (misc/operations_commands.py).
use strict;
use warnings;
use DBI;
use JSON::PP;

my $JSON = JSON::PP->new->canonical;

sub hex64 { my ($v) = @_; return defined $v && $v =~ /^[a-f0-9]{64}$/ }
sub uuid  { my ($v) = @_; return defined $v && $v =~ /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/ }
my %FLAG   = map { $_ => 1 } qw(always_run always_ask never);
my %ROLE   = map { $_ => 1 } qw(ai soc operator);
my %FINAL  = map { $_ => 1 } qw(expired rejected);

sub bounded_list {
    my ($value, $max) = @_;
    return [] unless defined $value;
    die "Expected bounded list\n" unless ref($value) eq 'ARRAY' && @$value <= $max;
    return $value;
}

sub sync_commands {
    my ($db, $in) = @_;
    die "Expected object\n" unless ref($in) eq 'HASH';
    my ($version) = $db->selectrow_array('SELECT dbVersion FROM setup LIMIT 1');
    die "Command approval schema unavailable\n" unless defined $version && $version >= 101;
    $db->begin_work;
    eval {
        for my $r (@{ bounded_list($in->{rules_insert}, 2048) }) {
            next unless ref($r) eq 'HASH' && hex64($r->{key}) && $FLAG{$r->{flag} // ''}
                && ($r->{source} // '') =~ /^(base|soc|learned|local)$/;
            # Never overwrite an existing row: flags change only through flag_set or the admin page.
            $db->do('INSERT IGNORE INTO operationsCommand (ruleKey,argvTemplate,params,flag,source,firstSeen) VALUES (?,?,?,?,?,?)',
                undef, $r->{key}, $JSON->encode($r->{argv}), $JSON->encode($r->{params} // {}), $r->{flag}, $r->{source}, $r->{at});
        }
        for my $m (@{ bounded_list($in->{mirror_flags}, 2048) }) {
            # Display copy of base/SOC pack flags; never overwrites a flag an admin changed.
            next unless ref($m) eq 'HASH' && hex64($m->{key}) && $FLAG{$m->{flag} // ''};
            $db->do("UPDATE operationsCommand SET flag=? WHERE ruleKey=? AND source IN ('base','soc') AND flagChangedVia IS NULL",
                undef, $m->{flag}, $m->{key});
        }
        for my $f (@{ bounded_list($in->{flag_set}, 64) }) {
            next unless ref($f) eq 'HASH' && hex64($f->{key}) && $FLAG{$f->{flag} // ''};
            $db->do('UPDATE operationsCommand SET flag=?,flagChangedBy=?,flagChangedVia=?,flagChangedAt=? WHERE ruleKey=?',
                undef, $f->{flag}, substr($f->{by} // '', 0, 255), substr($f->{via} // '', 0, 32), $f->{at}, $f->{key});
        }
        for my $p (@{ bounded_list($in->{proposed}, 64) }) {
            next unless ref($p) eq 'HASH' && hex64($p->{key});
            $db->do('UPDATE operationsCommand SET lastProposed=?,timesProposed=timesProposed+1 WHERE ruleKey=?', undef, $p->{at}, $p->{key});
        }
        for my $k (@{ bounded_list($in->{ran}, 64) }) {
            next unless hex64($k);
            $db->do('UPDATE operationsCommand SET timesRun=timesRun+1 WHERE ruleKey=?', undef, $k);
        }
        for my $a (@{ bounded_list($in->{asks_insert}, 64) }) {
            next unless ref($a) eq 'HASH' && uuid($a->{ask_id}) && hex64($a->{rule_key}) && hex64($a->{argv_sha256})
                && $ROLE{$a->{approver} // ''} && ref($a->{argv}) eq 'ARRAY';
            $db->do('INSERT IGNORE INTO operationsCommandAsk (askId,ruleKey,argv,argvSha256,issueKey,approverRole,allowedChoices,reason,expectedResult,recoveryPlan,createdAt,deadline) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                undef, $a->{ask_id}, $a->{rule_key}, $JSON->encode($a->{argv}), $a->{argv_sha256}, substr($a->{issue_key} // '', 0, 255),
                $a->{approver}, $JSON->encode($a->{choices} // {}), substr($a->{reason} // '', 0, 4000),
                substr($a->{expected_result} // '', 0, 4000), substr($a->{recovery_plan} // '', 0, 4000), $a->{created_at}, $a->{deadline});
        }
        for my $d (@{ bounded_list($in->{asks_decide}, 64) }) {
            # AI verdicts from the worker's own model call. Only while no person has answered.
            next unless ref($d) eq 'HASH' && uuid($d->{ask_id}) && ($d->{decision} // '') =~ /^(run|no)$/;
            $db->do("UPDATE operationsCommandAsk SET decision=?,decidedBy=?,decidedVia='ai',decidedAt=? WHERE askId=? AND decision='pending' AND consumedAt IS NULL",
                undef, $d->{decision}, substr($d->{by} // 'ai', 0, 255), $d->{at}, $d->{ask_id});
        }
        for my $d (@{ bounded_list($in->{asks_finish}, 64) }) {
            next unless ref($d) eq 'HASH' && uuid($d->{ask_id});
            my $final = $FINAL{$d->{decision} // ''} ? $d->{decision} : undef;
            $db->do('UPDATE operationsCommandAsk SET decision=COALESCE(?,decision),outcome=?,exitCode=?,consumedAt=? WHERE askId=? AND consumedAt IS NULL',
                undef, $final, substr($d->{outcome} // '', 0, 64), $d->{exit_code}, $d->{at}, $d->{ask_id});
        }
        $db->commit;
        1;
    } or do { my $error = $@; $db->rollback; die $error; };

    my $decode = sub { my ($text) = @_; my $v = eval { $JSON->decode($text) }; return $v };
    my @rules = map { {key=>$_->{ruleKey}, argv=>$decode->($_->{argvTemplate}), params=>$decode->($_->{params}),
                       flag=>$_->{flag}, source=>$_->{source}, flag_changed_via=>$_->{flagChangedVia}} }
        @{ $db->selectall_arrayref('SELECT ruleKey,argvTemplate,params,flag,source,flagChangedVia FROM operationsCommand LIMIT 20000', {Slice=>{}}) };
    my @asks = map { {ask_id=>$_->{askId}, argv=>$decode->($_->{argv}), argv_sha256=>$_->{argvSha256},
                      approver=>$_->{approverRole}, decision=>$_->{decision}, outcome=>$_->{outcome}, decided_by=>$_->{decidedBy},
                      decided_via=>$_->{decidedVia}, decided_at=>$_->{decidedAt}} }
        @{ $db->selectall_arrayref('SELECT askId,argv,argvSha256,approverRole,decision,outcome,decidedBy,decidedVia,decidedAt FROM operationsCommandAsk WHERE consumedAt IS NULL ORDER BY createdAt LIMIT 500', {Slice=>{}}) };
    return {rules=>\@rules, asks=>\@asks};
}

unless (caller) {
    die "Root required\n" unless $> == 0;
    local $/;
    my $input = <STDIN>;
    die "Input too large\n" if length($input // '') > 2 * 1024 * 1024;
    my $db = DBI->connect('DBI:mysql:database=' . ($ENV{TARASEC_COMMANDS_DB} // 'taransvar') . ';host=localhost', 'root', '',
        {RaiseError=>1, PrintError=>0, AutoCommit=>1});
    print $JSON->encode(sync_commands($db, decode_json($input || '{}')));
}
1;
