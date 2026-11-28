#!/usr/bin/perl
# The status report's srvcNtOk must name every failed TaraSec unit, not only
# a fixed list: on wt-gw1 six failed units were reported as "no failures".
use strict;
use warnings;
use FindBin;
open my $source, '<', "$FindBin::Bin/../misc/crontasks.pl" or die $!;
local $/; my $code = <$source>;
my ($routine) = $code =~ /(sub failedTaraUnits\s*\{.*?\n\})/s;
die 'Cannot locate failedTaraUnits' unless $routine;
eval $routine; die $@ if $@;
my $observed = join "\n",
	'tarasec-demo4-hotspot.service loaded failed failed TaraSec Demo 4 selective tagged traffic route',
	'tarasec-gateway-ai.service    loaded failed failed TaraSec gateway-local AI assessment',
	'tarasec-gateway.service       loaded failed failed TaraSec gateway firewall',
	'tarasec-gateway.service       loaded failed failed duplicate line',
	"\x{25cf} taralink.service loaded failed failed Taralink",
	'worker_conntrack.service      loaded failed failed Conntrack worker',
	'tarasec-ssh-window-3d79.timer loaded failed failed Timer',
	'isc-dhcp-server.service       loaded failed failed Not a TaraSec unit',
	'';
my @got = failedTaraUnits($observed);
my @want = qw(tarasec-demo4-hotspot tarasec-gateway-ai tarasec-gateway taralink worker_conntrack tarasec-ssh-window-3d79.timer);
die "Failed units mismatch: @got" unless "@got" eq "@want";
die 'Empty listing must report nothing' if failedTaraUnits('') || failedTaraUnits(undef);
die 'checkServices must use the failed-unit listing'
	unless $code =~ /list-units --failed --plain --no-legend 'tarasec\*' 'taralink\*' 'worker_\*'.*?failedTaraUnits\(\$listing\)/s;
die 'Configured services must not be reported twice' unless $code =~ /next if grep \{ \$_ eq \$unit \} \@errors;/;
print "Failed unit status checks passed\n";
