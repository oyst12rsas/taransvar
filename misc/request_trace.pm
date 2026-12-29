package request_trace;
use strict;
use warnings;
use Exporter qw(import);
use JSON::PP qw(decode_json);
use Socket qw(inet_aton inet_ntoa);

our @EXPORT_OK = qw(new_request_id local_source_ip new_request_trace);

sub new_request_id {
    open(my $fh, '<:raw', '/dev/urandom') or die "Cannot read /dev/urandom: $!";
    my $bytes = '';
    my $read = read($fh, $bytes, 16);
    close($fh);
    die "Could not generate a request ID" unless defined($read) && $read == 16;
    my @octets = unpack('C16', $bytes);
    $octets[6] = ($octets[6] & 0x0f) | 0x40;
    $octets[8] = ($octets[8] & 0x3f) | 0x80;
    return unpack('H*', pack('C16', @octets));
}

sub local_source_ip {
    my $raw = '';
    if (open(my $fh, '-|', 'netbird', 'status', '--json')) {
        local $/;
        $raw = <$fh> // '';
        close($fh);
        my $value = eval { decode_json($raw) };
        my $address = ref($value) eq 'HASH' ? ($value->{netbirdIp} // '') : '';
        $address =~ s{/.*$}{};
        return $address if _valid_ipv4($address);
    }

    if (open(my $fh, '-|', 'ip', '-4', '-o', 'addr', 'show', 'scope', 'global')) {
        my @addresses;
        while (my $line = <$fh>) {
            my ($iface, $address) = $line =~ /^\d+:\s+(\S+).*?\binet\s+(\d+(?:\.\d+){3})\//;
            push @addresses, [$iface, $address] if defined($address) && _valid_ipv4($address);
        }
        close($fh);
        for my $entry (@addresses) {
            return $entry->[1] if $entry->[0] =~ /^(?:wt|wg|nb)/;
        }
        return $addresses[0][1] if @addresses;
    }
    return 'unknown';
}

sub _valid_ipv4 {
    my ($address) = @_;
    return 0 unless defined($address) && $address =~ /^\d+(?:\.\d+){3}$/;
    return defined inet_aton($address) && inet_ntoa(inet_aton($address)) eq $address;
}

sub new_request_trace {
    return { request_id => new_request_id(), source_ip => local_source_ip() };
}

1;
