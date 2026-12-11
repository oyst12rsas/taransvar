package status_issues;
# The unit's own problems, found once per status report.
#
# crontasks.pl measures the unit every minute and sends the status to the DB
# servers. These checks turn that status into a list of problems, which goes
# in the same status: the Gatekeeper pages show it, and the operations agent
# on the unit opens a case for each red problem (its catalog key is
# status:<key>). Nothing finds the same problems a second time.
#
# The thresholds and texts are the ones html/gatekeeper/func/unitsMore.php
# used before units sent their own list; it still applies them to units that
# do not send one yet. tests/status_issues_test.php checks that both agree.
use strict;
use warnings;
use Exporter 'import';
our @EXPORT_OK = qw(status_issues);

# Fields that must be "1"; anything else means the part is not running.
my @RUNNING = (
    [knl       => tarakernel            => 'Tarakernel',            'tarakernel is not running'],
    [lnk       => taralink              => 'Taralink',              'taralink is not running'],
    [cron      => crontasks             => 'Cron task',             'crontasks.pl is not running'],
    [sshListen => admin_ssh             => 'Administrative SSH',    'Administrative SSH is not listening'],
    [dmesgOk   => kernel_log_collection => 'Kernel log collection', 'dmesg collection worker is not running'],
    [trfcOk    => traffic_reporting     => 'Traffic reporting',     'Traffic reporting pipeline is not running'],
);

sub _num { my ($v) = @_; return (defined $v && $v =~ /^\s*-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?\s*$/) ? $v + 0 : 0 }

sub status_issues {
    my ($status) = @_;
    my @issues;
    my $add = sub { push @issues, { key => $_[0], severity => $_[1], title => $_[2], message => $_[3] } };

    for my $check (@RUNNING) {
        my ($field, $key, $title, $text) = @$check;
        $add->($key, 'red', $title, "$text.") if exists $status->{$field} && ($status->{$field} // '') ne '1';
    }
    if (defined $status->{sqlThrds}) {
        my $v = _num($status->{sqlThrds});
        if ($v >= 25) { $add->('sql_threads', 'red', 'Running SQL threads', "$v SQL threads are actively running.") }
        elsif ($v > 12) { $add->('sql_threads', 'yellow', 'Running SQL threads', "$v SQL threads are actively running.") }
    }
    if (defined $status->{sqlConns}) {
        my $v = _num($status->{sqlConns});
        my $text = "$v SQL connections are open (running and sleeping).";
        if ($v >= 120) { $add->('sql_connections', 'red', 'SQL connections', $text) }
        elsif ($v >= 75) { $add->('sql_connections', 'yellow', 'SQL connections', $text) }
    }
    $add->('reboot_required', 'red', 'Reboot required', 'The system requires a reboot after upgrading.')
        if $status->{bootReq};
    if (defined $status->{updates}) {
        my ($total, $security) = map { _int($_) } (split /;/, $status->{updates}, -1)[0, 1];
        if ($security >= 1) { $add->('security_updates', 'red', 'Security updates', "$security security update(s) are waiting.") }
        elsif ($total >= 30) { $add->('updates', 'red', 'Updates', "$total updates are waiting.") }
        elsif ($total > 15) { $add->('updates', 'yellow', 'Updates', "$total updates are waiting.") }
    }
    if (defined $status->{lstUp}) {
        my $v = _num($status->{lstUp});
        my $days = int($v / 86400 + 0.5);
        if ($v >= 60*60*24*30) { $add->('system_update', 'red', 'System update', "Last update was $days days ago.") }
        elsif ($v > 60*60*24*7) { $add->('system_update', 'yellow', 'System update', "Last update was $days days ago.") }
    }
    if (defined $status->{ld}) {
        my @loads = map { _num($_) } split ' ', $status->{ld};
        my ($a, $b) = (@loads, 0, 0)[0, 1];
        my $load = @loads > 1 ? ($a > $b ? $a : $b) : $a;
        my $cpus = (defined $status->{cpuCount} && $status->{cpuCount} =~ /^\d+(?:\.\d+)?$/) ? int($status->{cpuCount}) : 1;
        $cpus = 1 if $cpus < 1;
        my $v = $load / $cpus;
        my $text = 'Load is ' . (0 + sprintf('%.2f', $v)) . " per CPU ($load across $cpus CPUs).";
        if ($v >= 2) { $add->('server_load', 'red', 'Server load', $text) }
        elsif ($v > .7) { $add->('server_load', 'yellow', 'Server load', $text) }
    }
    for my $check ([cpu => cpu_usage => 70, 90, 'CPU usage', '%'],
                   [cpuWait => cpu_io_wait => 10, 25, 'CPU I/O wait', '%'],
                   [dbScan => db_scan_rate => 100, 1000, 'DB scan rate', ' rows/second']) {
        my ($field, $key, $yellow, $red, $title, $unit) = @$check;
        next unless defined $status->{$field};
        my $v = _num($status->{$field});
        if ($v >= $red) { $add->($key, 'red', $title, "$v$unit.") }
        elsif ($v > $yellow) { $add->($key, 'yellow', $title, "$v$unit.") }
    }
    if (defined $status->{srvcNtOk}) {
        my @services = grep { $_ ne '' && $_ ne 'tarasec-gateway.service' }
            map { my $s = $_; $s =~ s/^\s+|\s+$//g; $s } split /,/, $status->{srvcNtOk};
        $add->('services', 'red', 'Services', 'Not running: ' . join(', ', @services) . '.') if @services;
    }
    if (defined $status->{usr}) {
        my $v = _num($status->{usr});
        if ($v >= 3) { $add->('active_users', 'red', 'Active users', "$v users are active.") }
        elsif ($v > 1) { $add->('active_users', 'yellow', 'Active users', "$v users are active.") }
    }
    return \@issues;
}

sub _int { my ($v) = @_; return (defined $v && $v =~ /^\s*(-?\d+)/) ? $1 + 0 : 0 }

1;
