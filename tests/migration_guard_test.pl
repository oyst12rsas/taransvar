use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../misc";
use upgrade_policy qw(migrationSqlIsUnsafe columnDefinitionMatches migrationNullDefault);

for my $case (
    [undef, '8.4.0', 1],
    ['NULL', '8.4.0', 0],
    ['NULL', '10.2.6-MariaDB', 0],
    ['NULL', '10.2.7-MariaDB', 1],
    ['NULL', '5.5.5-10.11.8-MariaDB', 1],
    ["'NULL'", '10.11.8-MariaDB', 0],
    ['', '10.11.8-MariaDB', 0],
    ['0', '10.11.8-MariaDB', 0],
) {
    die "Unexpected default handling for $case->[1]\n"
        unless !!migrationNullDefault(@$case[0,1]) == $case->[2];
}

# Destructive statements stay blocked.
for my $sql (
    'DROP TABLE unit',
    'ALTER TABLE unit DROP COLUMN unitType',
    'DELETE FROM traffic WHERE 1',
    'TRUNCATE TABLE syslog',
    'RENAME TABLE a TO b',
    'ALTER TABLE a RENAME COLUMN x TO y',
    "ALTER TABLE a ADD COLUMN s enum('a','b') DEFAULT 'a'; DROP TABLE b",
    "ALTER TABLE a ADD COLUMN y int -- don't\nDROP TABLE b, c COMMENT 'x'",
    "CREATE TABLE t (x int) /* it's fine */ DROP TABLE b COMMENT 'x'",
    "ALTER TABLE a ADD COLUMN y int # it's\nDROP TABLE b COMMENT 'x'",
) {
    die "Guard missed destructive SQL: $sql\n" unless migrationSqlIsUnsafe($sql);
}

# Foreign-key actions, literals, quoted identifiers and comments execute nothing.
for my $sql (
    'CONSTRAINT c FOREIGN KEY (b) REFERENCES t(b) ON DELETE CASCADE',
    'CONSTRAINT c FOREIGN KEY (b) REFERENCES t(b) ON DELETE SET NULL',
    'CONSTRAINT c FOREIGN KEY (b) REFERENCES t(b) ON DELETE RESTRICT ON UPDATE NO ACTION',
    'CONSTRAINT c FOREIGN KEY (b) REFERENCES t(b) ON UPDATE SET DEFAULT',
    "ALTER TABLE a ADD COLUMN action enum('allow','drop','delete') NOT NULL DEFAULT 'allow'",
    "ALTER TABLE a ADD COLUMN note varchar(64) COMMENT 'rows are never deleted here'",
    'ALTER TABLE a ADD COLUMN `drop` int',
    "CREATE TABLE t (x int) /* DROP nothing */",
    "ALTER TABLE a ADD COLUMN y int -- rename later\n",
) {
    die "Guard rejected safe SQL: $sql\n" if migrationSqlIsUnsafe($sql);
}

# Every reviewed migration in install.sql must pass the guard, so a false
# positive is caught here instead of on a test unit during the nightly upgrade.
my $sql_file = "$FindBin::Bin/../misc/install.sql";
open my $fh, '<', $sql_file or die "Cannot read $sql_file: $!\n";
my (%migration, $version);
while (my $line = <$fh>) {
    if ($line =~ /^#version\s+(\d+)\b/) { $version = $1 + 0; next; }
    next unless defined $version;
    next if $line =~ /^\s*(?:#|--|$)/;
    $migration{$version} .= $line;
}
close $fh;
# The reviewed index validator builds its SQL with join(', ', @columns).
# Check the actual migration text, not just the destructive SQL guard.
my @campaign_indexes = grep { /^CREATE INDEX\b/i }
    map { s/^\s+|\s+$//gr } split /;/, $migration{114};
die "Migration 114 does not match the reviewed campaign index\n"
    unless @campaign_indexes == 1 && uc($campaign_indexes[0]) eq
        uc('CREATE INDEX appBotCommand_campaign ON appBotCommand (campaignId, state)');

my $checked = 0;
for my $target (sort { $a <=> $b } grep { $_ >= 89 } keys %migration) {
    for my $statement (grep { /\S/ } split /;/, $migration{$target}) {
        die "Reviewed migration $target fails the unsafe-SQL guard: " . substr($statement =~ s/\s+/ /gr, 0, 120) . "\n"
            if migrationSqlIsUnsafe($statement);
    }
    $checked++;
}
die "No reviewed migrations found\n" unless $checked;
# Column checks accept both MariaDB and MySQL information_schema forms.
my @match = (
    ['char(36)', 'YES', 'NULL', 'char(36)', undef, 'YES', '10.11.14-MariaDB'],          # MariaDB: no default
    ['char(36)', 'YES', undef, 'char(36)', undef, 'YES', '10.11.14-MariaDB'],           # MySQL: no default
    ["enum('a','b')", 'NO', "'a'", "enum('a','b')", 'a'],            # MariaDB quoted
    ["enum('a','b')", 'NO', 'a', "enum('a','b')", 'a'],              # MySQL literal
    ['smallint(5) unsigned', 'YES', 'NULL', qr/^smallint(?:\(5\))? unsigned$/i, undef, 'YES', '10.11.14-MariaDB'],
);
my @mismatch = (
    ['char(36)', 'YES', 'NULL', 'char(36)', undef, 'YES', '8.4.0'],
    ['char(36)', 'YES', "'NULL'", 'char(36)', undef, 'YES', '10.11.14-MariaDB'],        # string default 'NULL'
    ['char(36)', 'NO', 'NULL', 'char(36)', undef, 'YES', '10.11.14-MariaDB'],           # wrong nullability
    ['char(32)', 'YES', 'NULL', 'char(36)', undef, 'YES', '10.11.14-MariaDB'],          # wrong type
    ["enum('a','b')", 'NO', "'b'", "enum('a','b')", 'a'],            # wrong default
    ['varchar(45)', 'NO', 'NULL', 'varchar(45)', ''],               # expected '' default
);
columnDefinitionMatches(@$_) or die "Column check rejected a matching definition: @{[map { $_ // 'undef' } @$_]}\n" for @match;
columnDefinitionMatches(@$_) and die "Column check accepted a wrong definition: @{[map { $_ // 'undef' } @$_]}\n" for @mismatch;

print "Migration guard checks passed ($checked reviewed migrations)\n";
