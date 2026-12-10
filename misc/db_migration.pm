package db_migration;
# Rerun-safe schema migrations for both MySQL and MariaDB.
#
# Every statement in a numbered migration must be safe to run again. MariaDB
# accepts "ADD COLUMN IF NOT EXISTS" and "ADD INDEX IF NOT EXISTS"; MySQL does
# not. install.sql keeps writing IF NOT EXISTS, and plan_statement() checks
# information_schema itself and sends the statement without IF NOT EXISTS, or
# skips it when the column or index is already there.
#
# Statement rules (anything else stops the migration, so a new kind of change
# gets reviewed before it can run twice):
#   CREATE TABLE        must say IF NOT EXISTS (both engines support it)
#   ALTER TABLE         ADD COLUMN / ADD INDEX|KEY / ADD UNIQUE [INDEX|KEY]
#                       (existence is checked) and MODIFY / ALTER COLUMN
#                       (they converge on rerun)
#   CREATE [UNIQUE] INDEX name ON table (...)   existence is checked
#   UPDATE              must have a WHERE clause written so that a rerun
#                       changes nothing (for example "WHERE x IS NULL")
#   INSERT              must be INSERT IGNORE or use ON DUPLICATE KEY UPDATE
use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(read_migrations plan_statement split_statements split_clauses start_version run_migrations existence_checks);

# Returns { version => sql } from install.sql.
sub read_migrations {
    my ($file) = @_;
    open my $fh, '<', $file or die "Cannot read $file: $!\n";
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
    return \%migration;
}

# The lowest of the version recorded in setup and the newest version in the
# checkout. A database that claims a newer number than the checkout (a test
# branch, or a number later reused on main) is moved back to the checkout's
# number, so later upgrades rerun the changes it may have missed.
sub start_version {
    my ($recorded, $latest) = @_;
    return $recorded < $latest ? $recorded : $latest;
}

# Split on semicolons outside quotes.
sub split_statements {
    my ($sql) = @_;
    my @out;
    my ($cur, $quote) = ('', '');
    for my $ch (split //, $sql) {
        if ($quote) {
            $quote = '' if $ch eq $quote;
        } elsif ($ch eq "'" || $ch eq '"' || $ch eq '`') {
            $quote = $ch;
        } elsif ($ch eq ';') {
            push @out, $cur;
            $cur = '';
            next;
        }
        $cur .= $ch;
    }
    push @out, $cur;
    return grep { /\S/ } map { s/^\s+|\s+$//gr } @out;
}

# Split an ALTER TABLE body on commas outside parentheses and quotes.
sub split_clauses {
    my ($body) = @_;
    my @out;
    my ($cur, $depth, $quote) = ('', 0, '');
    for my $ch (split //, $body) {
        if ($quote) {
            $quote = '' if $ch eq $quote;
        } elsif ($ch eq "'" || $ch eq '"' || $ch eq '`') {
            $quote = $ch;
        } elsif ($ch eq '(') {
            $depth++;
        } elsif ($ch eq ')') {
            $depth--;
        } elsif ($ch eq ',' && $depth == 0) {
            push @out, $cur;
            $cur = '';
            next;
        }
        $cur .= $ch;
    }
    push @out, $cur;
    return grep { /\S/ } map { s/^\s+|\s+$//gr } @out;
}

my $NAME = qr/`?(\w+)`?/;

# $has->{column}->(table, column) and $has->{index}->(table, index) report
# what already exists. Returns the SQL to send (possibly none).
sub plan_statement {
    my ($statement, $has) = @_;
    my $s = $statement =~ s/^\s+|\s+$//gr;

    if ($s =~ /^CREATE\s+TABLE\s/i) {
        die "CREATE TABLE must say IF NOT EXISTS: " . short($s) . "\n"
            unless $s =~ /^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s/i;
        return ($s);
    }
    if ($s =~ /^CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?$NAME\s+ON\s+$NAME\s*(\(.*)$/is) {
        my ($unique, $index, $table, $rest) = ($1 // '', $2, $3, $4);
        return () if $has->{index}->($table, $index);
        return ("CREATE ${unique}INDEX `$index` ON `$table` $rest");
    }
    if ($s =~ /^ALTER\s+TABLE\s+$NAME\s+(.*)$/is) {
        my ($table, $body) = ($1, $2);
        my @keep;
        for my $clause (split_clauses($body)) {
            if ($clause =~ /^ADD\s+(UNIQUE\s+(?:INDEX\s+|KEY\s+)?|INDEX\s+|KEY\s+)(?:IF\s+NOT\s+EXISTS\s+)?$NAME\s*(\(.*)$/is) {
                my ($kind, $index, $rest) = ($1, $2, $3);
                $kind =~ s/\s+$//;
                next if $has->{index}->($table, $index);
                push @keep, "ADD " . uc($kind) . " `$index` $rest";
            } elsif ($clause =~ /^ADD\s+(?:PRIMARY|FOREIGN|CONSTRAINT|FULLTEXT|SPATIAL|CHECK)\b/i) {
                die "Not rerun-safe in $table: " . short($clause) . "\n";
            } elsif ($clause =~ /^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?$NAME\s+(.*)$/is) {
                my ($column, $definition) = ($1, $2);
                next if $has->{column}->($table, $column);
                push @keep, "ADD COLUMN `$column` $definition";
            } elsif ($clause =~ /^(?:MODIFY|ALTER)\s/i) {
                push @keep, $clause;
            } else {
                die "Not rerun-safe in $table: " . short($clause) . "\n";
            }
        }
        return () unless @keep;
        return ("ALTER TABLE `$table` " . join(', ', @keep));
    }
    if ($s =~ /^UPDATE\s/i) {
        die "UPDATE needs a WHERE clause that makes a rerun change nothing: " . short($s) . "\n"
            unless $s =~ /\sWHERE\s/i;
        return ($s);
    }
    if ($s =~ /^INSERT\s/i) {
        die "INSERT must be INSERT IGNORE or use ON DUPLICATE KEY UPDATE: " . short($s) . "\n"
            unless $s =~ /^INSERT\s+IGNORE\s/i || $s =~ /\sON\s+DUPLICATE\s+KEY\s+UPDATE\s/i;
        return ($s);
    }
    die "Statement kind is not known to be rerun-safe: " . short($s) . "\n";
}

# Existence checks against information_schema for plan_statement().
sub existence_checks {
    my ($dbh) = @_;
    return {
        column => sub {
            my ($table, $column) = @_;
            return scalar $dbh->selectrow_array(
                'SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
                undef, $table, $column);
        },
        index => sub {
            my ($table, $index) = @_;
            return scalar $dbh->selectrow_array(
                'SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?',
                undef, $table, $index);
        },
    };
}

# Apply migrations ($current + 1) .. $latest and record each in setup.dbVersion.
# Returns the version reached.
sub run_migrations {
    my ($dbh, $migration, $current, $latest, $emit) = @_;
    $emit ||= sub { print "$_[0]\n" };
    my $has = existence_checks($dbh);
    for my $target (($current + 1) .. $latest) {
        my $sql = $migration->{$target};
        die "Missing migration $target; database remains at $current\n"
            unless defined $sql;
        my @statements = split_statements($sql);
        die "Empty migration $target\n" unless @statements;
        my $has_version_marker = 0;
        for my $statement (@statements) {
            if ($statement =~ /^UPDATE\s+setup\s+SET\s+dbVersion\s*=\s*\Q$target\E\s*$/i) {
                $has_version_marker++;
                next;
            }
            my $guard_sql = $statement;
            $guard_sql =~ s/\bON\s+DELETE\s+CASCADE\b//ig; # Foreign-key action is not a DELETE statement.
            die "Unsafe SQL in migration $target: DROP/DELETE/TRUNCATE/RENAME\n"
                if $guard_sql =~ /\b(?:DROP|DELETE|TRUNCATE|RENAME)\b/i;
            $dbh->do($_) for plan_statement($statement, $has);
        }
        die "Expected one version marker for migration $target\n"
            unless $has_version_marker == 1;
        $dbh->do('UPDATE setup SET dbVersion = ?', undef, $target);
        $emit->("DB migration $target applied");
        $current = $target;
    }
    return $current;
}

sub short {
    my ($s) = @_;
    $s =~ s/\s+/ /g;
    return length($s) > 120 ? substr($s, 0, 117) . '...' : $s;
}

1;
