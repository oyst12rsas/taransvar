#!/usr/bin/perl
# Apply reviewed TaraSec database migrations on the local database.
use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use upgrade_policy qw(requireUpgradeConfirmation);
use DBI;

die "Usage: upgrade_db.pl [--confirmed]\n" if @ARGV && (@ARGV != 1 || $ARGV[0] ne '--confirmed');
requireUpgradeConfirmation('/etc/tarasec-deployment-mode', scalar(@ARGV), -t STDIN, sub {
    print "Apply this production database schema upgrade? [yes/no]: ";
    my $answer = <STDIN> // '';
    return $answer =~ /^yes\s*$/i;
});

my $sql_file = "$FindBin::Bin/install.sql";
open my $fh, '<', $sql_file or die "Cannot read $sql_file: $!\n";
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
    or die "No numbered SQL migrations found in $sql_file\n";

# The reviewed range includes separating the NetBird management address from
# the default-route address (setup.publicIP), and the nullable
# traffic.observedBytes column (106).
# Future versions must be reviewed before enabling unattended execution.
my $reviewed_through = 106;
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
    my $current = $rows->[0][0] + 0;
    die "DB version $current is newer than checkout version $latest\n"
        if $current > $latest;
    die "DB version $current predates the reviewed migration range (89-$reviewed_through)\n"
        if $current < 89 && $current != $latest;
    die "Checkout version $latest exceeds reviewed version $reviewed_through\n"
        if $latest > $reviewed_through && $current < $latest;

    for my $target (($current + 1) .. $latest) {
        my $sql = $migration{$target};
        die "Missing migration $target; database remains at $current\n"
            unless defined $sql;
        my @statements = grep { /\S/ } split /;/, $sql;
        die "Empty migration $target\n" unless @statements;
        my $has_version_marker = 0;
        for my $statement (@statements) {
            $statement =~ s/^\s+|\s+$//g;
            if ($statement =~ /^UPDATE\s+setup\s+SET\s+dbVersion\s*=\s*\Q$target\E\s*$/i) {
                $has_version_marker++;
                next;
            }
            my $guard_sql = $statement;
            $guard_sql =~ s/\bON\s+DELETE\s+CASCADE\b//ig; # Foreign-key action is not a DELETE statement.
            die "Unsafe SQL in migration $target: DROP/DELETE/TRUNCATE/RENAME\n"
                if $guard_sql =~ /\b(?:DROP|DELETE|TRUNCATE|RENAME)\b/i;
            if ($target == 103 && $statement =~ /^ALTER TABLE partnerRouter ADD COLUMN ipCategory\b/i) {
                add_column($dbh, 'partnerRouter', 'ipCategory', $statement, "enum('public','administrative')", 'public');
            } elsif ($target == 106 && $statement =~ /^ALTER TABLE traffic ADD COLUMN observedBytes\b/i) {
                add_nullable_column($dbh, 'traffic', 'observedBytes', $statement, qr/^bigint(?:\(20\))? unsigned$/);
            } else {
                $dbh->do($statement);
            }
        }
        die "Expected one version marker for migration $target\n"
            unless $has_version_marker == 1;
        my $updated = $dbh->do(
            'UPDATE setup SET dbVersion = ? WHERE dbVersion = ?',
            undef, $target, $target - 1
        );
        die "Migration $target completed but version marker not updated\n"
            unless $updated == 1;
        print "DB migration $target applied\n";
        $current = $target;
    }
    print "DB schema version $current matches checkout\n";
    1;
};
my $error = $@;
$dbh->selectrow_array('SELECT RELEASE_LOCK(?)', undef, $lock);
$dbh->disconnect;
die "DB migration stopped: $error" unless $ok;

# MySQL has no ADD COLUMN IF NOT EXISTS: add the column only when it is missing,
# then check that an existing column has the expected nullable type.
sub add_nullable_column {
    my ($dbh, $table, $column, $statement, $type_pattern) = @_;
    my $metadata_sql = <<'SQL';
SELECT COLUMN_TYPE, IS_NULLABLE
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?
SQL
    my $definition = $dbh->selectrow_arrayref($metadata_sql, undef, $table, $column);
    unless ($definition) {
        $dbh->do($statement);
        $definition = $dbh->selectrow_arrayref($metadata_sql, undef, $table, $column);
    }
    die "Unexpected definition for $table.$column\n"
        unless $definition && lc($definition->[0]) =~ $type_pattern && $definition->[1] eq 'YES';
}

# The migration lock serializes schema checks and changes across upgrade runs.
sub add_column {
    my ($dbh, $table, $column, $statement, $expected_type, $expected_default) = @_;
    my $metadata_sql = <<'SQL';
SELECT COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?
SQL
    my $definition = $dbh->selectrow_arrayref($metadata_sql, undef, $table, $column);
    unless ($definition) {
        $dbh->do($statement);
        $definition = $dbh->selectrow_arrayref($metadata_sql, undef, $table, $column);
    }

    die "Unexpected definition for $table.$column\n" unless $definition;
    my ($type, $nullable, $default) = @$definition;
    # MariaDB reports quoted string defaults. MySQL reports the literal value.
    die "Unexpected definition for $table.$column\n"
        unless $type eq $expected_type && $nullable eq 'NO'
        && defined $default && ($default eq $expected_default || $default eq "'$expected_default'");
}
