#!/usr/bin/perl
# Apply reviewed TaraSec database migrations on the local database.
use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use upgrade_policy qw(requireUpgradeConfirmation);
use DBI;
use db_migration qw(read_migrations start_version run_migrations);

my ($confirmed, $from) = (0, undef);
while (@ARGV) {
    my $arg = shift @ARGV;
    if ($arg eq '--confirmed') { $confirmed = 1; }
    elsif ($arg eq '--from' && @ARGV && $ARGV[0] =~ /^\d+$/) { $from = shift(@ARGV) + 0; }
    else { die "Usage: upgrade_db.pl [--confirmed] [--from VERSION]\n"; }
}
requireUpgradeConfirmation('/etc/tarasec-deployment-mode', $confirmed, -t STDIN, sub {
    print "Apply this production database schema upgrade? [yes/no]: ";
    my $answer = <STDIN> // '';
    return $answer =~ /^yes\s*$/i;
});

my $sql_file = "$FindBin::Bin/install.sql";
my %migration = %{ read_migrations($sql_file) };

my $latest = (sort { $b <=> $a } keys %migration)[0]
    or die "No numbered SQL migrations found in $sql_file\n";

# Every migration from 89 on is rerun-safe on MySQL and MariaDB (db_migration.pm).
# Future versions must be reviewed before enabling unattended execution.
my $reviewed_through = 105;
my $dbh = DBI->connect(
    'DBI:mysql:database=taransvar;host=localhost', 'root', '',
    { RaiseError => 1, PrintError => 0, AutoCommit => 1 }
) or die "Cannot connect to local taransvar DB as root\n";

my $lock = 'taransvar:schema-upgrade';
my ($acquired) = $dbh->selectrow_array('SELECT GET_LOCK(?, 15)', undef, $lock);
die "Could not acquire DB migration lock\n" unless $acquired && $acquired == 1;

my $ok = eval {
    my $rows = $dbh->selectall_arrayref('SELECT dbVersion FROM setup');
    die "Expected one setup row, found " . scalar(@$rows) . "\n"
        unless @$rows == 1 && defined $rows->[0][0];
    my $recorded = $rows->[0][0] + 0;
    die "DB version $recorded predates the reviewed migration range (89-$reviewed_through)\n"
        if $recorded < 89 && $recorded != $latest;
    die "Checkout version $latest exceeds reviewed version $reviewed_through\n"
        if $latest > $reviewed_through && $recorded < $latest;
    die "--from $from is outside the rerun-safe range (89-$latest)\n"
        if defined $from && ($from < 89 || $from > $latest);

    # Start from the lowest of the recorded version and the checkout version.
    # Every change is rerun-safe, so starting lower only repeats work.
    my $current = start_version($recorded, $latest);
    $current = $from - 1 if defined $from && $from - 1 < $current;
    print "DB version $recorded is newer than checkout version $latest; continuing from $latest\n"
        if $recorded > $latest;
    $dbh->do('UPDATE setup SET dbVersion = ?', undef, $current) if $current != $recorded;

    $current = run_migrations($dbh, \%migration, $current, $latest);
    print "DB schema version $current matches checkout\n";
    1;
};
my $error = $@;
$dbh->selectrow_array('SELECT RELEASE_LOCK(?)', undef, $lock);
$dbh->disconnect;
die "DB migration stopped: $error" unless $ok;
