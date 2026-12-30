#!/usr/bin/perl
# persist_ai_candidates.pl must accept non-ASCII characters in the AI answer
# and hand the database UTF-8 bytes. No database needed.
use strict;
use warnings;
use JSON::PP qw(decode_json encode_json);
use FindBin;
use Test::More;

my $source = do { local $/; open my $fh, '<', "$FindBin::Bin/../misc/persist_ai_candidates.pl" or die $!; <$fh> };
for my $name (qw(decode_assessment db_text)) {
    my ($sub) = $source =~ /(sub $name \{.*?\n\})/s or die "$name not found\n";
    eval "$sub; 1" or die $@;
}

for my $summary ("plain", "n\x{fd}", "probe \x{2013} n\x{fd}") {
    my $answer = JSON::PP->new->encode({summary => $summary});
    for my $text ($answer, "```json\n$answer\n```") {
        my $data = decode_assessment(encode_json({text => $text}));
        ok($data && $data->{summary} eq $summary, 'answer decodes');
        my $bytes = db_text($data ? $data->{summary} : undef) // '';
        ok(!utf8::is_utf8($bytes) && utf8::decode($bytes) && $bytes eq $summary, 'database text is UTF-8 bytes');
    }
}
is(db_text(undef), undef, 'NULL stays NULL');
is(decode_assessment(encode_json({text => 'not json'})), undef, 'invalid JSON is still refused');
done_testing();
