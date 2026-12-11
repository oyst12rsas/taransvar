"""Gateway-only activity policy based on authenticated, associated Wi-Fi clients."""
import json
import re
from pathlib import Path
import time


MANAGED = Path('/etc/tarasec/managed-upgrade.json')
MAC = re.compile(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}')
INTERFACE = re.compile(r'[A-Za-z0-9_.:-]{1,15}')
INACTIVE = re.compile(r'^\s*inactive time:\s*(\d+)\s*ms\s*$')
IDLE_SECONDS = 120
NDSCTL_BUSY_RETRIES = 3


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


def _ndsctl(run, argv):
    """Retry only openNDS's explicit transient single-thread busy response."""
    result = {}
    for attempt in range(NDSCTL_BUSY_RETRIES):
        result = run(argv, 5)
        if result.get('exit_code') == 0 or 'thread is busy' not in str(result.get('output', '')).lower():
            return result
        if attempt + 1 < NDSCTL_BUSY_RETRIES:
            time.sleep(0.25)
    raise ValueError('openNDS control thread remained busy after 3 attempts')


def sample(run, trusted, now=None):
    """Fail closed unless ndsctl and iw both provide a current client snapshot.

    A gateway is quiet when no authenticated, associated Wi-Fi station has sent
    a frame in the preceding two minutes. No DB, demo-feed, or login-session
    activity is consulted by this policy.
    """
    now = time.time() if now is None else now
    try:
        ndsctl = _tool('ndsctl', trusted, ('/usr/bin/ndsctl', '/usr/sbin/ndsctl'))
        iw = _tool('iw', trusted, ('/usr/sbin/iw', '/usr/bin/iw'))
        status = _ndsctl(run, [ndsctl, 'status'])
        if status['exit_code'] != 0:
            raise ValueError('openNDS status is unavailable')
        interface = _interface(status['output'])
        clients = _ndsctl(run, [ndsctl, 'json'])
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
                'authenticated_wifi_clients': len(ages),
                'recent_wifi_clients': len(recent)}
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        busy = str(error) == 'openNDS control thread remained busy after 3 attempts'
        return {'checked_at': now, 'complete': False,
                'activity_policy': 'gateway_authenticated_wifi_only',
                'reason': 'gateway_wifi_activity_unavailable',
                'blocker': 'gateway_wifi_control_busy' if busy else 'gateway_wifi_activity_unavailable',
                'diagnostic': str(error)[:160]}
