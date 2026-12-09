"""Measure root filesystem pressure and report the results of housekeeping."""
import os
from pathlib import Path
import subprocess
import time


DEFAULT_DISK_THRESHOLD = 85
# Disjoint paths. These are common consumers, not a full filesystem inventory.
DISK_CATEGORIES = (
    '/var/lib/mysql', '/var/lib/docker', '/var/lib/containerd', '/var/lib/snapd',
    '/var/lib/tarasec/upgrade', '/var/log', '/var/cache/apt', '/var/spool', '/var/tmp', '/usr',
    '/home', '/root', '/opt', '/srv', '/tmp',
)


def root_disk():
    disk = os.statvfs('/')
    used = disk.f_blocks - disk.f_bfree
    return {
        'disk_used_bytes': used * disk.f_frsize,
        'disk_available_bytes': disk.f_bavail * disk.f_frsize,
        'disk_used_percent': 100 * used / max(1, used + disk.f_bavail),
    }


def housekeeping_evidence(before, after, threshold, steps):
    result = {
        'checked_at': int(time.time()),
        'disk_used_percent_before': round(before['disk_used_percent'], 2),
        'disk_used_percent_after': round(after['disk_used_percent'], 2),
        'disk_available_bytes_before': before['disk_available_bytes'],
        'disk_available_bytes_after': after['disk_available_bytes'],
        'disk_pressure_persists': after['disk_used_percent'] >= threshold,
        'steps': steps,
    }
    if result['disk_pressure_persists']:
        result['largest_categories'], result['inventory_status'] = disk_inventory()
    return result


def disk_inventory():
    """Compare allocated space in common categories on the root device."""
    device = os.stat('/').st_dev
    paths = []
    for name in DISK_CATEGORIES:
        path = Path(name)
        try:
            if path.resolve() == path and path.is_dir() and path.stat().st_dev == device:
                paths.append(name)
        except (OSError, RuntimeError):
            continue
    if not paths:
        return [], 'unavailable'
    try:
        scan = subprocess.run(['/usr/bin/du', '-x', '-s', '-B1', '--', *paths],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
        output, status = scan.stdout, 'partial' if scan.returncode else 'measured'
    except subprocess.TimeoutExpired as error:
        output, status = error.stdout or b'', 'partial'
    except OSError:
        return [], 'unavailable'
    sizes = []
    for line in output.decode(errors='replace').splitlines():
        size, _, name = line.partition('\t')
        if name in paths and size.isdecimal():
            sizes.append({'path': name, 'bytes': int(size)})
    return sorted(sizes, key=lambda item: item['bytes'], reverse=True)[:5], status
