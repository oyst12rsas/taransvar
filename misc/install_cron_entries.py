#!/usr/bin/env python3
"""Install TaraSec cron entries through crontab, preserving existing jobs."""

import argparse
import os
import subprocess

ENTRIES = {
    'core': (
        ('crontasks.pl', '* * * * * /bin/perl /root/taransvar/perl/crontasks.pl cron'),
        ('startup.pl', '@reboot /bin/perl /root/taransvar/perl/startup.pl > /root/wifi/log/startup.txt'),
    ),
    'hotspot': (
        ('sleepingbeauty.pl', '* * * * * perl /root/wifi/perl/sleepingbeauty.pl > /root/wifi/log/sleeping.txt'),
    ),
    'normalize': (),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('component', choices=ENTRIES)
    args = parser.parse_args()

    command = ['crontab', '-u', 'root']
    result = subprocess.run(
        [*command, '-l'], capture_output=True, env={**os.environ, 'LC_ALL': 'C'}
    )
    if result.returncode and result.stderr.strip() != b'no crontab for root':
        parser.exit(result.returncode, result.stderr.decode(errors='replace'))

    current = result.stdout
    updated = current if not current or current.endswith(b'\n') else current + b'\n'
    active_lines = [line for line in updated.splitlines() if not line.lstrip().startswith(b'#')]
    for marker, entry in ENTRIES[args.component]:
        if not any(marker.encode() in line for line in active_lines):
            updated += entry.encode() + b'\n'

    if updated != current:
        subprocess.run([*command, '-'], input=updated, check=True)


if __name__ == '__main__':
    main()
