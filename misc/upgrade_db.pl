#!/usr/bin/perl
# Apply reviewed TaraSec database migrations on the local database.
use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use upgrade_policy qw(requireUpgradeConfirmation migrationSqlIsUnsafe migrationNullDefault);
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

# Reviewed through migration 115. Adds an empty local simulator registry.
# Schema changes are verified against information_schema before being applied.
my $reviewed_through = 115;
my $dbh = DBI->connect(
    'DBI:mysql:database=taransvar;host=localhost', 'root', '',
    { RaiseError => 1, PrintError => 0, AutoCommit => 1 }
) or die "Cannot connect to local taransvar DB as root\n";

my $lock = 'taransvar:schema-upgrade';
my ($acquired) = $dbh->selectrow_array('SELECT GET_LOCK(?, 15)', undef, $lock);
die "Could not acquire DB migration lock\n" unless $acquired && $acquired == 1;

my %reviewed_indexes = (
    108 => ['hackReport', 'idx_hackreport_incident', [qw(ip sentByIp hrCategory lastSeen)]],
    109 => ['partnerRouterStatusLog', 'idx_statuslog_created', [qw(created ip)]],
    114 => ['appBotCommand', 'appBotCommand_campaign', [qw(campaignId state)]],
);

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
        s/^\s+|\s+$//g for @statements;
        # Check the whole migration before running any of it, so a rejected
        # migration never leaves the schema half-applied (DDL cannot roll back).
        for my $statement (@statements) {
            next if $statement =~ /^UPDATE\s+setup\s+SET\s+dbVersion\s*=\s*\Q$target\E\s*$/i;
            die "Unsafe SQL in migration $target: DROP/DELETE/TRUNCATE/RENAME\n"
                if migrationSqlIsUnsafe($statement);
        }
        my $has_version_marker = 0;
        for my $statement (@statements) {
            if ($statement =~ /^UPDATE\s+setup\s+SET\s+dbVersion\s*=\s*\Q$target\E\s*$/i) {
                $has_version_marker++;
                next;
            }
            if ($target == 103 && $statement =~ /^ALTER TABLE partnerRouter ADD COLUMN ipCategory\b/i) {
                add_column($dbh, 'partnerRouter', 'ipCategory', $statement, "enum('public','administrative')", 'public');
            } elsif ($target == 110 && $statement =~ /^ALTER TABLE unit ADD COLUMN unitType\b/i) {
                add_column($dbh, 'unit', 'unitType', $statement, 'varchar(24)', 'network_unit');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotRequest ADD COLUMN gatewayTaggingStatus\b/i) {
                add_column($dbh, 'appBotRequest', 'gatewayTaggingStatus', $statement, "enum('tagged','untagged','unknown')", 'unknown');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotRequest ADD COLUMN gatewayReportSource\b/i) {
                add_column($dbh, 'appBotRequest', 'gatewayReportSource', $statement, "enum('phone','simulator','unknown')", 'unknown');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotRequest ADD COLUMN gatewayAddress\b/i) {
                add_column($dbh, 'appBotRequest', 'gatewayAddress', $statement, 'varchar(45)', '');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotRequest ADD COLUMN gatewayClientIp\b/i) {
                add_column($dbh, 'appBotRequest', 'gatewayClientIp', $statement, 'varchar(45)', '');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotCommand ADD COLUMN commandType\b/i) {
                add_column($dbh, 'appBotCommand', 'commandType', $statement, "enum('clear_demo_tag','tcp_probe')", 'clear_demo_tag');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotCommand ADD COLUMN campaignId\b/i) {
                add_column($dbh, 'appBotCommand', 'campaignId', $statement, 'char(36)', undef, 'YES');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotCommand ADD COLUMN targetIp\b/i) {
                add_column($dbh, 'appBotCommand', 'targetIp', $statement, 'varchar(15)', undef, 'YES');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotCommand ADD COLUMN targetPort\b/i) {
                add_column($dbh, 'appBotCommand', 'targetPort', $statement, qr/^smallint(?:\(5\))? unsigned$/i, undef, 'YES');
            } elsif ($target == 114 && $statement =~ /^ALTER TABLE appBotCommand ADD CONSTRAINT appBotCommand_campaign_fk\b/i) {
                add_foreign_key($dbh, 'appBotCommand', 'appBotCommand_campaign_fk', 'campaignId', 'appBotCampaign', 'campaignId', $statement);
            } elsif ($reviewed_indexes{$target} && $statement =~ /^CREATE INDEX\b/i) {
                my $index = $reviewed_indexes{$target};
                my ($table, $name, $columns) = @$index;
                my $expected = 'CREATE INDEX ' . $name . ' ON ' . $table . ' (' . join(', ', @$columns) . ')';
                die "Unexpected index definition in migration $target\n"
                    unless uc($statement) eq uc($expected);
                add_index($dbh, $table, $name, $columns);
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

# The migration lock serializes schema checks and changes across upgrade runs.
sub add_column {
    my ($dbh, $table, $column, $statement, $expected_type, $expected_default, $expected_nullable) = @_;
    $expected_nullable //= 'NO';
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
    my $type_ok = ref($expected_type) ? ($type =~ $expected_type) : ($type eq $expected_type);
    my $default_ok = defined($expected_default)
        ? (defined($default) && ($default eq $expected_default || $default eq "'$expected_default'"))
        : migrationNullDefault($default, defined($default) ? scalar $dbh->selectrow_array('SELECT VERSION()') : undef);
    die "Unexpected definition for $table.$column\n"
        unless $type_ok && $nullable eq $expected_nullable && $default_ok;
}

sub add_foreign_key {
    my ($dbh, $table, $name, $column, $ref_table, $ref_column, $statement) = @_;
    my $metadata_sql = <<'SQL';
SELECT COLUMN_NAME, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
FROM information_schema.KEY_COLUMN_USAGE
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = ?
SQL
    my $read = sub { $dbh->selectall_arrayref($metadata_sql, undef, $table, $name) };
    my $existing = $read->();
    unless (@$existing) {
        $dbh->do($statement);
        $existing = $read->();
    }
    die "Could not verify foreign key $name on $table\n"
        unless @$existing == 1 && $existing->[0][0] eq $column
            && $existing->[0][1] eq $ref_table && $existing->[0][2] eq $ref_column;
}

sub add_index {
    my ($dbh, $table, $name, $columns) = @_;
    my $metadata_sql = <<'SQL';
SELECT COLUMN_NAME, NON_UNIQUE
FROM information_schema.STATISTICS
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?
ORDER BY SEQ_IN_INDEX
SQL
    my $read_index = sub {
        return $dbh->selectall_arrayref($metadata_sql, undef, $table, $name);
    };
    my $existing = $read_index->();
    if (!@$existing) {
        # Identifiers come only from the reviewed, hard-coded migration map above.
        $dbh->do('CREATE INDEX ' . $name . ' ON ' . $table . ' (' . join(', ', @$columns) . ')');
        $existing = $read_index->();
    }
    die "Could not verify index $name on $table\n" unless @$existing == @$columns;
    for my $i (0 .. $#$columns) {
        die "Unexpected definition for index $name on $table\n"
            unless $existing->[$i][0] eq $columns->[$i] && $existing->[$i][1] == 1;
    }
}
