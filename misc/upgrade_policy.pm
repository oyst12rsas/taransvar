package upgrade_policy;
use strict;
use warnings;
use Exporter 'import';
our @EXPORT_OK = qw(requireUpgradeConfirmation migrationSqlIsUnsafe migrationNullDefault);
# MariaDB 10.2.7+ quotes literal string defaults in information_schema.
# Only its bare NULL token can stand in for a SQL NULL.
sub migrationNullDefault {
    my ($value, $version) = @_;
    return 1 unless defined $value;
    return 0 unless $value eq 'NULL' && defined $version && $version =~ /MariaDB/i;
    return 0 unless $version =~ /^(?:5\.5\.5-)?(\d+)\.(\d+)\.(\d+)/;
    return $1 * 10000 + $2 * 100 + $3 >= 100207;
}

sub requireUpgradeConfirmation {
    my ($path, $confirmed, $interactive, $ask) = @_;
    return unless -e $path; # Legacy unconfigured hosts retain their prior policy.
    open(my $fh, '<', $path) or die "Cannot inspect upgrade policy\n";
    my $mode = <$fh> // ''; close($fh); $mode =~ s/^\s+|\s+$//g;
    return if $mode eq 'demo';
    die "Invalid upgrade mode; migration stopped\n" unless $mode eq 'production';
    return if $confirmed;
    die "Production database upgrades require confirmation: sudo tarasec upgrade\n" unless $interactive;
    die "Database upgrade postponed\n" unless $ask->();
}
# A reviewed migration may add schema but never DROP, DELETE, TRUNCATE or RENAME.
# Foreign-key actions (ON DELETE SET NULL), string literals (enum values,
# defaults, comments), quoted identifiers and SQL comments execute nothing,
# so they are removed before the keywords are matched.
sub migrationSqlIsUnsafe {
    my ($sql) = @_;
    my $guard = $sql // '';
    # One left-to-right pass, so a quote inside a comment (or a comment marker
    # inside a string) cannot hide a real statement that follows it.
    $guard =~ s{/\*.*?\*/|'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*"|`[^`]*`|(?:--(?=\s|$)|\#)[^\n]*}{ }gs;
    $guard =~ s/\bON\s+(?:DELETE|UPDATE)\s+(?:CASCADE|SET\s+NULL|SET\s+DEFAULT|RESTRICT|NO\s+ACTION)\b/ /ig;
    return $guard =~ /\b(?:DROP|DELETE|TRUNCATE|RENAME)\b/i ? 1 : 0;
}
1;
