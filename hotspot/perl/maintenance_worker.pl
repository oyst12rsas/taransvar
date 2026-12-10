#!/usr/bin/perl
use strict;
use warnings;
use Fcntl qw(:flock);
use File::Path qw(make_path);
use POSIX qw(strftime);
use lib '/root/wifi/perl';
use func;

my $lock_path = '/run/lock/tarasec-hotspot-maintenance.lock';
open my $lock, '>>', $lock_path or die "Cannot open worker lock: $!";
exit 0 unless flock($lock, LOCK_EX | LOCK_NB);

my $dbh = func::getConnection();
my $select = $dbh->prepare('SELECT maintenanceRequest FROM hotspotSetup LIMIT 1');
$select->execute();
my ($request) = $select->fetchrow_array();
$select->finish();
$dbh->do('UPDATE hotspotSetup SET lastAccessUpdatePoll = NOW()');
if (!defined($request) || $request eq '') {
    $dbh->disconnect();
    exit 0;
}

# Claim one recognized request before running it so timer retries cannot launch
# duplicate work. Unknown values are cleared and recorded as rejected.
my %commands = (
    debugserver  => ['/usr/bin/perl', '/root/wifi/perl/syssnapshot.pl'],
    setup_network => ['/usr/bin/perl', '/root/wifi/perl/setup_network.pl'],
);
my $claim = $dbh->prepare('UPDATE hotspotSetup SET maintenanceRequest = NULL WHERE maintenanceRequest = ?');
$claim->execute($request);
$claim->finish();
$dbh->disconnect();

my $result = '/var/www/html/temp/maintenanceRequest.txt';
make_path('/var/www/html/temp');
my $started = strftime('%Y-%m-%d %H:%M:%S UTC', gmtime());
open my $out, '>', $result or die "Cannot write maintenance result: $!";
print {$out} "Request: $request\nStarted: $started\n";
my $exit_code;
if (my $command = $commands{$request}) {
    my $pid = fork();
    die "Cannot fork maintenance command: $!" unless defined $pid;
    if ($pid == 0) {
        open STDOUT, '>&', $out or die "Cannot redirect stdout: $!";
        open STDERR, '>&', $out or die "Cannot redirect stderr: $!";
        exec {$command->[0]} @$command;
        die "Cannot execute $command->[0]: $!";
    }
    waitpid($pid, 0);
    $exit_code = $? == -1 ? 255 : ($? & 127) ? 128 + ($? & 127) : $? >> 8;
} else {
    print {$out} "Rejected unknown maintenance request.\n";
    $exit_code = 64;
}
my $finished = strftime('%Y-%m-%d %H:%M:%S UTC', gmtime());
print {$out} "Finished: $finished\nExit code: $exit_code\n";
close $out or die "Cannot finish maintenance result: $!";
chmod 0640, $result;
chown 0, (getgrnam('www-data'))[2] // 33, $result;
exit($exit_code == 0 ? 0 : 1);
