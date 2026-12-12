package upgrade_status;
use strict;
use warnings;
use JSON qw(decode_json encode_json);
use MIME::Base64 qw(decode_base64);
use File::Temp qw(tempfile);
use Exporter 'import';
our @EXPORT_OK = qw(softwareForReport upgradeReceipt);
sub softwareForReport {
    my ($software_path, $snapshot_path) = @_;
    my $value = _softwareForReport($software_path);
    # The combined version and managed result provide rollout evidence.
    # Publish component records only while there is something to resolve.
    if (ref($value->{components}) eq 'HASH') {
        my $components = $value->{components};
        for my $name (keys %$components) {
            my $component = $components->{$name};
            next unless ref($component) eq 'HASH' && ($component->{status} // '') eq 'completed';
            my $details = $component->{details};
            next if ref($details) eq 'HASH' &&
                ($details->{pending_configuration} || ($details->{approval_worker} // '') eq 'needs_configuration');
            delete $components->{$name};
        }
        delete $value->{components} unless keys %$components;
    }
    # Reporting only reads a bounded snapshot. Optional scheduler checks must
    # never fork, wait for systemd, or block the database/status heartbeat.
    my $path = $snapshot_path // '/var/lib/tarasec/upgrade/automatic-status.json';
    if (-f $path && !-l $path && (-s $path // 0) <= 8192) {
        if (open(my $fh, '<', $path)) {
            local $/;
            my $automatic = eval { decode_json(<$fh>) };
            close($fh);
            $value->{automatic_upgrade} = $automatic if ref($automatic) eq 'HASH';
        }
    }
    return $value;
}
sub _softwareForReport {
    my ($path) = @_;
    $path //= '/var/lib/tarasec/upgrade/software.json';
    return {version => undef, status => 'not_reported'} unless -f $path && !-l $path && (-s $path // 0) <= 32768;
    open(my $fh, '<', $path) or return {version => undef};
    local $/; my $value = eval { decode_json(<$fh>) }; close($fh);
    return {version => undef} unless ref($value) eq 'HASH';
    return $value;
}
sub upgradeReceipt {
    my ($response, $primary, $directory) = @_;
    return unless $primary && $response->is_success;
    $directory //= '/var/lib/tarasec/upgrade';
    return unless -d $directory && !-l $directory;
    my $raw = $response->header('X-Tarasec-Upgrade') // '';
    return unless length($raw) && length($raw) <= 8192 && $raw =~ m{^[A-Za-z0-9+/=]+$};
    my $value = eval { decode_json(decode_base64($raw)) };
    return unless ref($value) eq 'HASH' && ref($value->{pending}) eq 'ARRAY' && @{$value->{pending}} <= 8;
    # It is an advisory receipt, never an executable operation or permission.
    my $receipt = {checked_at => time(), pending => $value->{pending},
                   catalog_status => $value->{catalog_status} // 'unavailable'};
    my ($fh, $temp) = tempfile('notice-XXXXXX', DIR => $directory, UNLINK => 0);
    chmod(0600, $temp); print $fh encode_json($receipt); close($fh);
    rename($temp, "$directory/notice.json") or unlink($temp);
}
1;
