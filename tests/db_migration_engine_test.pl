#!/usr/bin/perl
# Run every migration from 89 on a real MySQL or MariaDB, twice, and check that
# the second run changes nothing. Needs an empty server reachable through:
#   TARASEC_TEST_DSN  (e.g. DBI:mysql:host=127.0.0.1;port=13306)
#   TARASEC_TEST_USER / TARASEC_TEST_PASS
# Skips when TARASEC_TEST_DSN is not set.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../misc";
use Test::More;
use DBI;
use db_migration qw(read_migrations run_migrations split_statements start_version);

my $dsn = $ENV{TARASEC_TEST_DSN} or plan skip_all => 'TARASEC_TEST_DSN not set';
my $root = DBI->connect($dsn, $ENV{TARASEC_TEST_USER} // 'root', $ENV{TARASEC_TEST_PASS} // '',
    { RaiseError => 1, PrintError => 0, AutoCommit => 1 });
my ($engine) = $root->selectrow_array('SELECT VERSION()');
diag("engine: $engine");
$root->do('DROP DATABASE IF EXISTS tarasec_migration_test');
$root->do('CREATE DATABASE tarasec_migration_test');
$root->do('USE tarasec_migration_test');
$root->do('SET FOREIGN_KEY_CHECKS = 0');

# The fresh-install schema predates some numbered columns, like an older node.
open my $fh, '<', "$FindBin::Bin/../db/taransvar.sql" or die $!;
my $schema = do { local $/; <$fh> };
close $fh;
$schema =~ s/^\s*--.*$//mg;
for my $statement (split_statements($schema)) {
    eval { $root->do($statement); 1 } or diag("schema statement skipped on $engine: " . substr($@, 0, 160));
}
$root->do('SET FOREIGN_KEY_CHECKS = 1');
$root->do('DELETE FROM setup');
$root->do("INSERT INTO setup (dbVersion, isGlobalDbServer, globalDb1ip, adminIP) VALUES (88, b'0', INET_ATON('81.88.19.252'), INET_ATON('10.0.0.1'))");

my $migrations = read_migrations("$FindBin::Bin/../misc/install.sql");
my ($latest) = sort { $b <=> $a } keys %$migrations;
my @log;
my $emit = sub { push @log, $_[0] };

is(run_migrations($root, $migrations, 88, $latest, $emit), $latest, "first run reaches $latest on $engine");
my $col = sub {
    scalar $root->selectrow_array('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', undef, @_);
};
ok($col->('partnerRouter', 'ipCategory'), 'migration 103 column exists');
ok($col->('setup', 'publicIP'), 'migration 105 column exists');
is($root->selectrow_array('SELECT INET_NTOA(globalDb1ip) FROM setup'), '100.68.126.0', 'migration 104 moved the original address');
is($root->selectrow_array('SELECT INET_NTOA(publicIP) FROM setup'), '10.0.0.1', 'migration 105 copied adminIP');

my $snapshot = sub {
    $root->selectall_arrayref(
        'SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1, 2');
};
my $index_snapshot = sub {
    $root->selectall_arrayref(
        'SELECT TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX, COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() ORDER BY 1, 2, 3');
};
my ($before, $before_idx) = ($snapshot->(), $index_snapshot->());

# A value set by hand must survive a rerun of 104.
$root->do("UPDATE setup SET globalDb1ip = INET_ATON('192.0.2.7')");
is(run_migrations($root, $migrations, 88, $latest, $emit), $latest, "second run from 89 completes on $engine");
is_deeply($snapshot->(), $before, 'second run left every column unchanged');
is_deeply($index_snapshot->(), $before_idx, 'second run left every index unchanged');
is($root->selectrow_array('SELECT INET_NTOA(globalDb1ip) FROM setup'), '192.0.2.7', 'rerun of 104 kept the hand-set address');

# A database that claims a newer version than the checkout is moved back.
is(start_version($latest + 3, $latest), $latest, 'newer recorded version falls back to the checkout');

$root->do('DROP DATABASE tarasec_migration_test');
done_testing();
