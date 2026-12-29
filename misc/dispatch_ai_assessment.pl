#!/usr/bin/perl
use strict;
use warnings;
use Fcntl qw(:flock);

my $pending = '/run/tarasec-ai.pending';
my $lastRun = '/run/tarasec-ai.last';
my $lockFile = '/run/tarasec-ai-dispatch.lock';
my $failures = '/run/tarasec-ai.failures';
my $cooldown = $ENV{TARASEC_AI_COOLDOWN_SEC} || 300;
my $maxCooldown = 3600;

exit 0 unless -s $pending;

open(my $lock, '>', $lockFile) or die "Cannot open $lockFile: $!\n";
exit 0 unless flock($lock, LOCK_EX | LOCK_NB);

my $now = time();
my $last = 0;
if (-e $lastRun) {
    open(my $lf, '<', $lastRun);
    my $v = <$lf>;
    close($lf);
    $last = int($v || 0);
}

# A failed run keeps the trigger pending. Without counting the attempt, the
# one-minute timer retried a failing assessment every minute; back off instead.
my $failed = 0;
if (open(my $ff, '<', $failures)) {
    my $v = <$ff>;
    close($ff);
    $failed = int($v || 0);
}
sub backoff {
    my ($n) = @_;
    $n = 10 if $n > 10;
    my $wait = $cooldown * (2 ** $n);
    return $wait > $maxCooldown && $maxCooldown > $cooldown ? $maxCooldown : $wait;
}
my $wait = backoff($failed);

if ($last && ($now - $last) < $wait) {
    print "AI assessment pending; cooldown has ".($wait - ($now - $last))." seconds left.\n";
    exit 0;
}

my $queued = '';
if (open(my $pf, '<', $pending)) {
    local $/;
    $queued = <$pf> || '';
    close($pf);
}

open(my $lf, '>', $lastRun) or die "Cannot write $lastRun: $!\n";
print $lf $now."\n";
close($lf);

my $rc = system('/usr/bin/systemctl', 'start', 'tarasec-ai.service');
if ($rc == 0) {
    unlink $pending;
    unlink $failures;
    print "Triggered TaraSec AI assessment for queued events:\n$queued";
} else {
    $failed++;
    open(my $ff, '>', $failures) or die "Cannot write $failures: $!\n";
    print $ff $failed."\n";
    close($ff);
    my $next = backoff($failed);
    warn "tarasec-ai.service failed ($failed in a row); pending trigger retained, next try in about ${next}s.\n";
}
