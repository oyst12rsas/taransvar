#!/usr/bin/perl
# Apply reviewed additive TaraSec schema migrations on the local database.
use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use upgrade_policy qw(requireUpgradeConfirmation);
use DBI;
use JSON::PP ();
use POSIX ();

die "Usage: upgrade_db.pl [--confirmed]\n" if @ARGV && (@ARGV != 1 || $ARGV[0] ne '--confirmed');
requireUpgradeConfirmation('/etc/tarasec-deployment-mode', scalar(@ARGV), -t STDIN, sub {
    print "Apply this production database schema upgrade? [yes/no]: ";
    my $answer = <STDIN> // '';
    return $answer =~ /^yes\s*$/i;
});

# Full details stay in a log on this computer. The status file holds one short,
# safe sentence; the status report sends it to the central server.
my $state_dir = $ENV{TARASEC_UPGRADE_STATE} // '/var/lib/tarasec/upgrade';
my $log_file = $ENV{TARASEC_DB_UPGRADE_LOG} // '/var/log/tarasec-db-upgrade.log';
my ($current, $reason, $step);

sub logLine {
    my ($text) = @_;
    rename($log_file, "$log_file.1") if (-s $log_file // 0) > 1_000_000;
    my $old = umask(0077);
    if (open(my $log, '>>', $log_file)) {
        print $log POSIX::strftime('%Y-%m-%dT%H:%M:%SZ ', gmtime), $text, ($text =~ /\n\z/ ? '' : "\n");
        close($log);
    }
    umask($old);
}

sub saveStatus {
    my ($status, $text) = @_;
    $text =~ s/[^A-Za-z0-9_., ()\/-]//g;
    my $file = "$state_dir/db-upgrade.json";
    mkdir $state_dir unless -d $state_dir;
    if (open(my $out, '>', "$file.tmp")) {
        print $out JSON::PP::encode_json({status => $status, version => $current,
            reason => substr($text, 0, 110), at => time() + 0});
        close($out) && chmod(0644, "$file.tmp") && rename("$file.tmp", $file) && return;
    }
    warn "Could not save the database upgrade status in $state_dir\n";
}

# Stops with our own wording, which is safe to send. Raw database errors only go to the log.
sub stop { $reason = $_[0]; die "$_[0]\n"; }

sub consolidate {
    my $output = '';
    my $pid = open(my $pipe, '-|') // stop('could not start the comparison');
    if (!$pid) {
        open(STDERR, '>&', \*STDOUT);
        exec('python3', "$FindBin::Bin/db_consolidate.py", '--checkout', '--apply') or POSIX::_exit(127);
    }
    while (my $line = <$pipe>) { print $line; $output .= $line; }
    my $ok = close($pipe);
    logLine("Comparison with the official database:\n$output");
    return if $ok;
    stop($output =~ /^REASON ([^\n]+)/m ? $1 : 'the comparison could not finish');
}

my $dbh;
my $lock = 'taransvar:schema-upgrade';
my $ok = eval {
my $sql_file = "$FindBin::Bin/install.sql";
open my $fh, '<', $sql_file or stop("cannot read install.sql");
my (%migration, $version);
while (my $line = <$fh>) {
    if ($line =~ /^#version\s+(\d+)\b/) {
        $version = $1 + 0;
        next;
    }
    next unless defined $version;
    next if $line =~ /^\s*(?:#|--|$)/;
    $migration{$version} .= $line;
}
close $fh;

my $latest = (sort { $b <=> $a } keys %migration)[0]
    or stop("no numbered updates found in install.sql");

# The reviewed range is additive, widens types, or adds demo metadata.
# Future versions must be reviewed before enabling unattended execution.
my $reviewed_through = 103;
$step = "connecting to the database";
$dbh = DBI->connect(
    'DBI:mysql:database=taransvar;host=localhost', 'root', '',
    { RaiseError => 1, PrintError => 0, AutoCommit => 1 }
) or die "Cannot connect to local taransvar DB as root\n";
$step = "reading the version";

my ($acquired) = $dbh->selectrow_array('SELECT GET_LOCK(?, 15)', undef, $lock);
stop("another database upgrade is running") unless $acquired && $acquired == 1;

    my $rows = $dbh->selectall_arrayref('SELECT dbVersion FROM setup');
    stop("expected one setup row, found " . scalar(@$rows))
        unless @$rows == 1 && defined $rows->[0][0];
    $current = $rows->[0][0] + 0;
    stop("version $current is newer than checkout version $latest")
        if $current > $latest;
    stop("version $current is older than the reviewed range (89-103)")
        if $current < 89 && $current != $latest;
    stop("checkout version $latest exceeds reviewed version $reviewed_through")
        if $latest > $reviewed_through && $current < $latest;

    for my $target (($current + 1) .. $latest) {
        $step = "update $target";
        my $sql = $migration{$target};
        stop("update $target is missing")
            unless defined $sql;
        if ($target == 103) { # Consolidation point: the version is set only if this succeeds.
            consolidate();
        }
        my @statements = grep { /\S/ } split /;/, $sql;
        stop("update $target is empty") unless @statements;
        my $has_version_marker = 0;
        for my $statement (@statements) {
            $statement =~ s/^\s+|\s+$//g;
            if ($statement =~ /^UPDATE\s+setup\s+SET\s+dbVersion\s*=\s*\Q$target\E\s*$/i) {
                $has_version_marker++;
                next;
            }
            my $guard_sql = $statement;
            $guard_sql =~ s/\bON\s+DELETE\s+CASCADE\b//ig; # Foreign-key action is not a DELETE statement.
            stop("unsafe SQL in update $target (DROP/DELETE/TRUNCATE/RENAME)")
                if $guard_sql =~ /\b(?:DROP|DELETE|TRUNCATE|RENAME)\b/i;
            $dbh->do($statement);
        }
        stop("update $target needs one version marker")
            unless $has_version_marker == 1;
        my $updated = $dbh->do(
            'UPDATE setup SET dbVersion = ? WHERE dbVersion = ?',
            undef, $target, $target - 1
        );
        stop("update $target ran but its number was not saved")
            unless $updated == 1;
        print "DB migration $target applied\n";
        $current = $target;
    }
    print "DB schema version $current matches checkout\n";
    1;
};
my $error = $@;
if ($dbh) {
    eval { $dbh->selectrow_array('SELECT RELEASE_LOCK(?)', undef, $lock); };
    $dbh->disconnect;
}
if ($ok) {
    saveStatus('ok', '');
    exit 0;
}
logLine("STOPPED: $error");
$reason //= 'database error while ' . ($step =~ /^update/ ? "running $step" : $step // 'starting');
my $where = defined $current ? "Database stayed at $current" : 'Database not upgraded';
# A second runner waiting on the lock must not replace the first runner's result.
saveStatus('failed', "$where, $reason") unless $reason =~ /^another database upgrade/;
die "DB migration stopped: $where, $reason\nDetails: $log_file\n";
