#!/usr/bin/perl
# The AI assessment answer can contain non-ASCII characters ("–", "é").
# decodeAiResponse in misc/request-AI.pl must accept them: it used to call
# decode_json on the already-decoded text field and die "Wide character".
use strict;
use warnings;
use JSON;
use FindBin;

my $source = do { local $/; open my $fh, '<', "$FindBin::Bin/../misc/request-AI.pl" or die $!; <$fh> };
my ($sub) = $source =~ /(sub decodeAiResponse \{.*?\n\})/s or die "decodeAiResponse not found\n";
eval "$sub; 1" or die $@;

my $summary = "probe \x{2013} n\x{fd}";
my $raw = encode_json({text => JSON->new->encode({summary => $summary})});   # bytes, as Flowise sends
my $fenced = encode_json({text => "```json\n".JSON->new->encode({summary => $summary})."\n```"});
my $fails = 0;
for my $case ([plain => $raw], [fenced => $fenced]) {
    my $decoded = eval { decodeAiResponse($case->[1]) };
    if ($decoded && $decoded->{summary} eq $summary) { print "ok - $case->[0] non-ASCII answer decodes\n" }
    else { print "not ok - $case->[0]: ".($@ || 'wrong summary')."\n"; $fails++ }
}
exit($fails ? 1 : 0);
