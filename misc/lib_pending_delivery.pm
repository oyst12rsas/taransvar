package lib_pending_delivery;
# Limits for resending queued partner requests. No database or network use.
use strict;
use warnings;
use Exporter 'import';
our @EXPORT_OK = qw(delivery_expired delivery_host host_blocked note_result);

my $START_SECONDS   = 24 * 3600;
my $RELEASE_SECONDS = 7 * 24 * 3600;   # A release lifts a restriction, so try longer.
my $MAX_HTTP_FAILURES = 20;            # One bad request must not block the rest.

sub delivery_expired {
    my ($url, $category, $age) = @_;
    return 0 unless defined $category && $category eq 'AssistanceRequest';
    return 0 unless defined $age;
    my $release = ($url // '') =~ /[?&]active=0(?:&|$)/;
    return $age > ($release ? $RELEASE_SECONDS : $START_SECONDS) ? 1 : 0;
}

sub delivery_host {
    my ($url) = @_;
    return ($url // '') =~ m{^https?://([^/?#]+)}i ? lc $1 : '';
}

sub host_blocked {
    my ($state, $host) = @_;
    return 0 if $host eq '';
    return ($state->{$host}{down} || ($state->{$host}{failures} // 0) >= $MAX_HTTP_FAILURES) ? 1 : 0;
}

# HTTP::Tiny reports a connection problem or timeout as status 599.
sub note_result {
    my ($state, $host, $success, $status) = @_;
    return if $success || $host eq '';
    $state->{$host}{failures}++;
    $state->{$host}{down} = 1 if ($status // 0) == 599;
}

1;
