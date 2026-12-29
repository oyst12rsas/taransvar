#!/usr/bin/perl
use strict;
use warnings;
use lib ('/root/taransvar/perl');
use DBI;
use Digest::SHA qw(sha256_hex);
use HTTP::Tiny;
use JSON::PP qw(encode_json decode_json);
use POSIX qw(strftime);
use func;

# Generates manager credentials/tokens locally. If MAIL_SERVICE_URL is set in
# /etc/tarasec.conf, unsent email-verification requests are submitted to the
# TaraSec back-office template mail service. Gateway approval remains local.
# The relay health result is written to /run/tarasec-mail-relay-status.json and
# is also sent as a partial gateway status report to the global DB server(s).

my $STATUS_FILE = '/run/tarasec-mail-relay-status.json';

sub report_mail_status_to_db {
    my ($dbh, $status) = @_;

    my $payload = encode_json({
        _partialStatus => 1,
        mailCfg        => $status->{configured} ? 1 : 0,
        mailRelay      => $status->{relayReachable} ? 1 : 0,
        mailSend       => $status->{sendingService} ? 1 : 0,
        mailChecked    => $status->{checkedAt} // '',
        mailErr        => $status->{error} // '',
    });

    my $sth = $dbh->prepare(q{
        SELECT INET_NTOA(globalDb1ip) AS db1,
               INET_NTOA(globalDb2ip) AS db2,
               INET_NTOA(globalDb3ip) AS db3
          FROM setup
         LIMIT 1
    });
    $sth->execute();
    my $row = $sth->fetchrow_hashref() || {};
    $sth->finish();

    my %seen;
    my $http = HTTP::Tiny->new(timeout => 3);
    for my $db_ip ($row->{db1}, $row->{db2}, $row->{db3}) {
        next unless defined($db_ip) && $db_ip ne '';
        next if $seen{$db_ip}++;

        my $res = $http->post("http://$db_ip/script/statusReport.php", {
            headers => {'content-type' => 'application/json'},
            content => $payload,
        });
        if ($res->{success}) {
            print "Mail health reported to DB server $db_ip.\n";
        } else {
            my $code = $res->{status} // 0;
            my $reason = $res->{reason} // 'unknown error';
            warn "Unable to report mail health to DB server $db_ip: HTTP $code $reason\n";
        }
    }
}

sub write_mail_status {
    my ($dbh, %status) = @_;
    $status{checkedAt} = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());

    if (open(my $fh, '>', $STATUS_FILE)) {
        print $fh encode_json(\%status), "\n";
        close($fh);
        chmod 0644, $STATUS_FILE;
    }

    eval { report_mail_status_to_db($dbh, \%status); 1 } or do {
        warn "Unable to publish mail health status: $@";
    };
}

sub random_hex_32 {
    my $value = `openssl rand -hex 32 2>/dev/null`;
    chomp $value;
    die "Unable to generate secure random value with openssl\n"
        unless $value =~ /^[0-9a-f]{64}$/;
    return $value;
}

sub read_tarasec_config {
    my %cfg;
    my $file = '/etc/tarasec.conf';
    return \%cfg unless -r $file;
    open(my $fh, '<', $file) or return \%cfg;
    while (my $line = <$fh>) {
        chomp $line;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '' || $line =~ /^#/;
        my ($k, $v) = split(/\s*=\s*/, $line, 2);
        if (defined($k) && defined($v)) {
            $v =~ s/^['"]|['"]$//g;
            $cfg{$k} = $v;
        }
    }
    close($fh);
    return \%cfg;
}

my $dbh = getConnection();
my $select = $dbh->prepare(q{
    SELECT managerRequestId
    FROM managerRequest
    WHERE credentialHash IS NULL
      AND rejectedTime IS NULL
      AND (expires IS NULL OR expires > NOW())
    ORDER BY managerRequestId
    LIMIT 20
});

eval { $select->execute(); 1 } or do {
    print "managerRequest table not available yet; nothing to generate.\n";
    $dbh->disconnect();
    exit 0;
};

my $update = $dbh->prepare(q{
    UPDATE managerRequest
       SET credentialPlain = ?, credentialHash = ?, credentialCreatedTime = NOW(),
           expires = IF(gatewayApprovedTime IS NOT NULL, NULL, expires),
           active = IF(gatewayApprovedTime IS NOT NULL, b'1', active)
     WHERE managerRequestId = ? AND credentialHash IS NULL
});

while (my $row = $select->fetchrow_hashref()) {
    my $credential = random_hex_32();
    $update->execute($credential, sha256_hex($credential), $row->{managerRequestId});
    print "Generated manager credential for request $row->{managerRequestId}.\n"
        if $update->rows > 0;
}
$update->finish();
$select->finish();

# No verification email: management access needs administrator approval and, at every
# login, a Google sign-in whose email matches the request (managerAuth.php).
$dbh->disconnect();
