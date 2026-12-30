#!/usr/bin/perl
use strict;
use warnings;
use FindBin;
use File::Temp qw(tempfile);
open my $source, '<', "$FindBin::Bin/../misc/crontasks.pl" or die $!;
local $/; my $code = <$source>;
my ($routine) = $code =~ /(sub statusDeploymentMode\s*\{.*?\n\})/s;
die 'Cannot locate statusDeploymentMode' unless $routine;
eval $routine; die $@ if $@;
for my $case (["demo\n", 'demo'], [" Production \n", 'production'], ['', '']) {
	my ($fh, $path) = tempfile(); print $fh $case->[0]; close $fh;
	die "Mode mismatch for '$case->[0]'" unless statusDeploymentMode($path) eq $case->[1];
}
die 'Missing mode file must not count as demo' if statusDeploymentMode('/nonexistent/tarasec-mode') eq 'demo';
# The report must store the full local JSON but send sshCtl only in demo mode.
my ($report) = $code =~ /^sub reportStatus\s*\{(.*?)^\}/ms;
die 'Cannot locate reportStatus' unless defined $report;
# The local operations handoff can occur between serialization and filtering.
my $local = index($report, 'my $cLocalJson = encode_json(\%json);');
my $filter = index($report, 'delete $json{"sshCtl"} unless statusDeploymentMode() eq "demo";');
my $outbound = index($report, 'my $cJson = encode_json(\%json);');
die 'Local status must capture sshCtl before filtering' unless $local >= 0 && $local < $filter;
die 'Outbound status must apply the demo-only sshCtl filter' unless $filter < $outbound;
die 'Local store must use the unfiltered JSON' unless $report =~ /networkStatus = \?.*?execute\(\$cLocalJson\)/s;
print "SSH control status privacy checks passed\n";
