"""Gateway-only activity policy based on authenticated, associated Wi-Fi clients."""
import json
import os
import re
from pathlib import Path
import time


MANAGED = Path('/etc/tarasec/managed-upgrade.json')
MAC = re.compile(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}')
INTERFACE = re.compile(r'[A-Za-z0-9_.:-]{1,15}')
INACTIVE = re.compile(r'^\s*inactive time:\s*(\d+)\s*ms\s*$')
IDLE_SECONDS = 120
NDSCTL_CANDIDATES = ('/usr/bin/ndsctl', '/usr/sbin/ndsctl')
# Traffic evidence written by the activity collector (operations_activity.py).
TRAFFIC_EVIDENCE = Path('/run/tarasec-operations/activity.json')
TRAFFIC_EVIDENCE_MAX_AGE = 120


def is_gateway(trusted):
    """Use enrolled roles, falling back to the installer's explicit gateway flag."""
    try:
        path = trusted(MANAGED)
        if path.stat().st_size > 65536:
            raise ValueError('Oversized managed roles')
        roles = json.loads(path.read_text()).get('roles')
        if isinstance(roles, list) and 'gateway' in roles:
            return True
    except (OSError, ValueError, TypeError, AttributeError):
        pass

    # Standard installation and upgrade routines derive the gateway role from
    # this explicit local setting. Check it even when the enrolled role file is
    # valid: that file can predate a gateway role change and is refreshed only
    # by an upgrade.
    try:
        path = trusted(Path('/etc/tarasecfw.conf'))
        if path.stat().st_size > 65536:
            return False
        configured = None
        for line in path.read_text().splitlines():
            match = re.fullmatch(r"\s*IS_GATEWAY\s*=\s*(?:['\"]([^'\"]*)['\"]|([^\s#]+))\s*(?:#.*)?", line)
            if match:
                configured = (match.group(1) if match.group(1) is not None else match.group(2)).lower()
        return configured in {'1', 'yes', 'true', 'on'}
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _tool(name, trusted, candidates):
    for candidate in candidates:
        try:
            path = trusted(Path(candidate))
            if path.is_file() and path.stat().st_mode & 0o111:
                return str(path)
        except (OSError, ValueError):
            continue
    raise ValueError(name + ' is unavailable')


def _interface(status):
    matches = re.findall(r'^Managed interface:\s*\[?([A-Za-z0-9_.:-]{1,15})\]?\s*$',
                         status, re.M)
    if len(matches) != 1 or not INTERFACE.fullmatch(matches[0]):
        raise ValueError('Hotspot interface is unavailable')
    return matches[0]


def _authenticated_macs(raw):
    if len(raw) > 1048576:
        raise ValueError('openNDS client list is oversized')
    data = json.loads(raw)
    clients = data.get('clients') if isinstance(data, dict) else None
    if not isinstance(clients, dict) or len(clients) > 4096:
        raise ValueError('openNDS client list is invalid')
    result = set()
    for key, client in clients.items():
        if not isinstance(client, dict):
            raise ValueError('openNDS client record is invalid')
        if client.get('state') != 'Authenticated':
            continue
        mac = client.get('mac', key)
        if not isinstance(mac, str) or not MAC.fullmatch(mac):
            raise ValueError('Authenticated client has no valid MAC')
        result.add(mac.lower())
    return result


def _station_inactivity(raw):
    stations = {}
    mac = None
    inactive = None
    for line in raw.splitlines() + ['Station __end__']:
        match = re.match(r'^Station\s+([^\s]+)', line)
        if match:
            if mac is not None:
                if inactive is None:
                    raise ValueError('Wi-Fi station activity is unavailable')
                stations[mac] = inactive
            mac = match[1].lower()
            if mac == '__end__':
                break
            if not MAC.fullmatch(mac):
                raise ValueError('Wi-Fi station identity is invalid')
            inactive = None
            continue
        match = INACTIVE.fullmatch(line)
        if match and mac is not None:
            inactive = int(match[1])
    return stations


def sample(run, trusted, now=None):
    """Busy only on positive evidence of client activity; otherwise quiet.

    A gateway is busy when an authenticated, associated Wi-Fi station has sent
    a frame in the preceding two minutes. When the hotspot cannot be read
    (no openNDS, e.g. a WireGuard-only gateway, or ndsctl/iw failing), fresh
    traffic evidence from the activity collector decides instead; with no such
    evidence the gateway is quiet. An unreadable source is never a blocker.
    """
    now = time.time() if now is None else now
    try:
        ndsctl = _tool('ndsctl', trusted, NDSCTL_CANDIDATES)
        iw = _tool('iw', trusted, ('/usr/sbin/iw', '/usr/bin/iw'))
        status = run([ndsctl, 'status'], 5)
        if status['exit_code'] != 0:
            raise ValueError('openNDS status is unavailable')
        interface = _interface(status['output'])
        clients = run([ndsctl, 'json'], 5)
        if clients['exit_code'] != 0:
            raise ValueError('openNDS client list is unavailable')
        authenticated = _authenticated_macs(clients['output'])
        stations = run([iw, 'dev', interface, 'station', 'dump'], 5)
        if stations['exit_code'] != 0:
            raise ValueError('Wi-Fi station activity is unavailable')
        activity = _station_inactivity(stations['output'])
        ages = [activity[mac] // 1000 for mac in authenticated if mac in activity]
        recent = [age for age in ages if age < IDLE_SECONDS]
        quiet_for = min(ages) if ages else IDLE_SECONDS
        return {'checked_at': now, 'complete': True, 'active_demo': False,
                'meaningful_traffic': bool(recent), 'quiet_for_seconds': quiet_for,
                'activity_policy': 'gateway_authenticated_wifi_only',
                'hotspot_installed': True,
                'authenticated_wifi_clients': len(ages),
                'recent_wifi_clients': len(recent)}
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        return _without_hotspot(trusted, now, str(error)[:160])


def _without_hotspot(trusted, now, diagnostic):
    """Quiet unless fresh traffic evidence shows meaningful client traffic."""
    sample = {'checked_at': now, 'complete': True, 'active_demo': False,
              'meaningful_traffic': False, 'quiet_for_seconds': IDLE_SECONDS,
              'activity_policy': 'gateway_authenticated_wifi_only',
              'hotspot_installed': any(os.path.lexists(c) for c in NDSCTL_CANDIDATES),
              'hotspot_activity': 'unavailable', 'diagnostic': diagnostic,
              'evidence': 'none', 'authenticated_wifi_clients': 0, 'recent_wifi_clients': 0}
    try:
        path = trusted(TRAFFIC_EVIDENCE)
        if path.stat().st_size > 65536:
            return sample
        traffic = json.loads(path.read_text())
        checked = traffic.get('checked_at')
        if (type(checked) in (int, float) and 0 <= now - checked <= TRAFFIC_EVIDENCE_MAX_AGE
                and traffic.get('meaningful_traffic') is True):
            quiet_for = traffic.get('quiet_for_seconds', 0)
            sample.update(meaningful_traffic=True, evidence='traffic',
                          quiet_for_seconds=quiet_for if type(quiet_for) in (int, float) and quiet_for >= 0 else 0)
        elif type(checked) in (int, float) and 0 <= now - checked <= TRAFFIC_EVIDENCE_MAX_AGE:
            sample['evidence'] = 'traffic'
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return sample
