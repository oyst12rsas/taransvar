#!/usr/bin/perl
use strict;
use warnings;
use FindBin;
local $/;
open my $lib, '<', "$FindBin::Bin/../misc/lib_cron.pm" or die $!; my $libCode = <$lib>; close $lib;
open my $cron, '<', "$FindBin::Bin/../misc/crontasks.pl" or die $!; my $cronCode = <$cron>; close $cron;
my ($exports) = $libCode =~ /our \@EXPORT = qw\(([^)]*)\)/;
die 'Cannot locate lib_cron exports' unless defined $exports;
# crontasks.pl calls setSystemError on taralink failures; unexported it dies at runtime.
for my $name (qw(setSystemError clearSystemError)) {
	die "$name must be exported by lib_cron" unless $exports =~ /\b\Q$name\E\b/;
	die "$name must be defined in lib_cron" unless $libCode =~ /^sub \Q$name\E \{/m;
}
# The latched protection error is cleared, and reported as cleared, once both run.
die 'crontasks must clear the system error when tarakernel and taralink run'
	unless $cronCode =~ /if \(\$json\{"knl"\} eq "1" && \$json\{"lnk"\} && clearSystemError\(\)\) \{\s*.*?\$json\{"err"\} = "";\s*\$json\{"errSev"\} = 0;/s;
my $protection = index($cronCode, 'setSystemError(8, "Protection degraded: Taralink failed to start');
my $clear = index($cronCode, 'clearSystemError()');
die 'clearing must follow the protection checks' unless $protection > 0 && $clear > $protection;
print "System error clearing checks passed\n";
