#!/usr/bin/perl
# Unit tests for misc/db_migration.pm: rerun-safe planning without a database.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../misc";
use Test::More;
use db_migration qw(read_migrations plan_statement split_statements split_clauses start_version);

my (%columns, %indexes);
my $has = {
    column => sub { $columns{lc "$_[0].$_[1]"} },
    index  => sub { $indexes{lc "$_[0].$_[1]"} },
};

is(start_version(105, 106), 105, 'start from the recorded version when it is lower');
is(start_version(107, 106), 106, 'a database newer than the checkout falls back to the checkout');
is(start_version(106, 106), 106, 'equal versions run nothing');

is_deeply([split_statements("UPDATE a SET b='x;y' WHERE c=1;\nUPDATE setup SET dbVersion = 1;")],
    ["UPDATE a SET b='x;y' WHERE c=1", 'UPDATE setup SET dbVersion = 1'], 'semicolons inside quotes do not split');
is_deeply([split_clauses("ADD COLUMN a ENUM('x','y') NOT NULL, ADD INDEX i (a, b)")],
    ["ADD COLUMN a ENUM('x','y') NOT NULL", 'ADD INDEX i (a, b)'], 'commas inside parentheses do not split');

my $add = "ALTER TABLE setup ADD COLUMN IF NOT EXISTS publicIP int(10) unsigned DEFAULT NULL AFTER adminIP";
is_deeply([plan_statement($add, $has)],
    ['ALTER TABLE `setup` ADD COLUMN `publicIP` int(10) unsigned DEFAULT NULL AFTER adminIP'],
    'missing column: IF NOT EXISTS is removed, so MySQL accepts it');
$columns{'setup.publicip'} = 1;
is_deeply([plan_statement($add, $has)], [], 'existing column: skipped');
is_deeply([plan_statement('ALTER TABLE setup ADD COLUMN publicIP int', $has)], [],
    'a plain ADD COLUMN is checked too');

my $index = 'alter table traffic add index if not exists idx_t (lastSeen, ipFrom)';
is_deeply([plan_statement($index, $has)], ['ALTER TABLE `traffic` ADD INDEX `idx_t` (lastSeen, ipFrom)'], 'missing index');
$indexes{'traffic.idx_t'} = 1;
is_deeply([plan_statement($index, $has)], [], 'existing index: skipped');
is_deeply([plan_statement('CREATE UNIQUE INDEX u1 ON issue (a)', $has)], ['CREATE UNIQUE INDEX `u1` ON `issue` (a)'], 'CREATE INDEX missing');
$indexes{'issue.u1'} = 1;
is_deeply([plan_statement('CREATE INDEX IF NOT EXISTS u1 ON issue (a)', $has)], [], 'CREATE INDEX existing: skipped');

my $multi = "ALTER TABLE s ADD COLUMN IF NOT EXISTS v ENUM('a','b') NOT NULL DEFAULT 'a' AFTER t,\n"
          . "ADD COLUMN IF NOT EXISTS g VARCHAR(120) NOT NULL DEFAULT '', ADD INDEX IF NOT EXISTS ix (v,g)";
$columns{'s.v'} = 1;
is_deeply([plan_statement($multi, $has)],
    ["ALTER TABLE `s` ADD COLUMN `g` VARCHAR(120) NOT NULL DEFAULT '', ADD INDEX `ix` (v,g)"],
    'multi-clause ALTER keeps only what is missing');
is_deeply([plan_statement('alter table p modify decision enum(\'a\',\'b\') not null', $has)],
    ["ALTER TABLE `p` modify decision enum('a','b') not null"], 'MODIFY converges on rerun and is kept');

ok(eval { plan_statement('CREATE TABLE IF NOT EXISTS x (a int)', $has); 1 }, 'CREATE TABLE IF NOT EXISTS allowed');
ok(!eval { plan_statement('CREATE TABLE x (a int)', $has); 1 }, 'CREATE TABLE without IF NOT EXISTS refused');
ok(!eval { plan_statement('UPDATE setup SET a = 1', $has); 1 }, 'UPDATE without WHERE refused');
ok(!eval { plan_statement('INSERT INTO t VALUES (1)', $has); 1 }, 'plain INSERT refused');
ok(eval { plan_statement('INSERT IGNORE INTO t VALUES (1)', $has); 1 }, 'INSERT IGNORE allowed');
ok(!eval { plan_statement('ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES u(a)', $has); 1 },
    'ADD CONSTRAINT refused until it has an existence check');
ok(!eval { plan_statement('CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.a=1', $has); 1 },
    'unknown statement kinds refused');

# Every migration the runner may execute must plan cleanly.
my $migrations = read_migrations("$FindBin::Bin/../misc/install.sql");
my ($latest) = sort { $b <=> $a } keys %$migrations;
my $none = { column => sub { 0 }, index => sub { 0 } };
for my $version (89 .. $latest) {
    my $sql = $migrations->{$version};
    ok(defined $sql, "migration $version exists") or next;
    my @markers = grep { /^UPDATE\s+setup\s+SET\s+dbVersion\s*=\s*$version\s*$/i } split_statements($sql);
    is(scalar @markers, 1, "migration $version has one version marker");
    for my $statement (split_statements($sql)) {
        next if $statement =~ /^UPDATE\s+setup\s+SET\s+dbVersion\s*=/i;
        ok(eval { plan_statement($statement, $none); 1 }, "migration $version is rerun-safe")
            or diag($@);
    }
}

done_testing();
