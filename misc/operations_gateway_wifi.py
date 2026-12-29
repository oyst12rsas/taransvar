"""Gateway activity policy based on meaningful authenticated hotspot data use."""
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
ACCOUNTING_WINDOW_SECONDS = IDLE_SECONDS
MEANINGFUL_USAGE_MIB_PER_MINUTE = 0.25
NDSCTL_CANDIDATES = ('/usr/bin/ndsctl', '/usr/sbin/ndsctl')
MARIADB_CANDIDATES = ('/usr/bin/mariadb', '/usr/bin/mysql')
# Background phone checks and keepalives should not block gateway maintenance.
# Count only authenticated users transferring at least 256 KiB in a usage
# minute. userusage rows are measured byte deltas, not request or association
# events, and ordinary phone background traffic does not extend the idle timer.
ACCOUNTING_SQL = (
    "SELECT COUNT(DISTINCT active_minutes.user), COALESCE(TIMESTAMPDIFF(SECOND, "
    "STR_TO_DATE(MAX(activity_minute), '%Y-%m-%d %H:%i'), NOW()), -1) FROM ("
    "SELECT u.user, u.yyyymmddhh AS activity_minute "
    "FROM userusage u WHERE u.mb > 0 AND EXISTS ("
    "SELECT 1 FROM session s WHERE s.username = u.user AND s.ip = u.ip AND s.active = 1) "
    "AND u.yyyymmddhh >= DATE_FORMAT(NOW() - INTERVAL "
    + str(ACCOUNTING_WINDOW_SECONDS + 60) + " SECOND, '%Y-%m-%d %H:%i') "
    + "GROUP BY u.user, u.yyyymmddhh HAVING SUM(u.mb) >= "
    + str(MEANINGFUL_USAGE_MIB_PER_MINUTE) + ") active_minutes")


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
    """Busy only while a logged-in user has meaningful data use; otherwise quiet.

    Only logged-in users with meaningful measured data use count. Radio frames,
    client association, and low-volume background requests do not keep the
    gateway busy. Hotspot accounting blocks maintenance when an active user
    transfers at least 256 KiB in a usage minute and the two-minute idle period
    has not elapsed. Low-volume usage does not extend the timer. Missing evidence
    alone does not make it busy.
    """
    now = time.time() if now is None else now
    sample = {'checked_at': now, 'complete': True, 'active_demo': False,
              'meaningful_traffic': False, 'quiet_for_seconds': IDLE_SECONDS,
              'activity_policy': 'gateway_authenticated_wifi_meaningful_usage',
              'hotspot_installed': any(os.path.lexists(c) for c in NDSCTL_CANDIDATES),
              'authenticated_wifi_clients': 0, 'recent_wifi_clients': 0,
              'accounting_active_users': 0,
              'accounting_minimum_mib_per_minute': MEANINGFUL_USAGE_MIB_PER_MINUTE,
              'accounting_window_seconds': 60,
              'evidence': []}
    busy_quiet_for = []
    try:
        wifi = _wifi_stations(run, trusted)
        sample['evidence'].append('wifi')
        sample.update(authenticated_wifi_clients=wifi['authenticated'], recent_wifi_clients=wifi['recent'])
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        sample['wifi_diagnostic'] = str(error)[:160]
    try:
        users, age = _accounting(run, trusted)
        sample['evidence'].append('accounting')
        sample['accounting_active_users'] = users
        if users:
            busy_quiet_for.append(max(0, age - 60))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        sample['accounting_diagnostic'] = str(error)[:160]
    if busy_quiet_for:
        quiet_for = min(busy_quiet_for)
        sample.update(meaningful_traffic=quiet_for < IDLE_SECONDS,
                      quiet_for_seconds=quiet_for)
    return sample


def _wifi_stations(run, trusted):
    """Authenticated Wi-Fi stations and how many sent a frame in the last two minutes."""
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
    return {'authenticated': len(ages), 'recent': len(recent),
            'quiet_for': min(recent) if recent else IDLE_SECONDS}


def _accounting(run, trusted):
    """(logged-in users with recent data use, seconds since the newest usage minute began)."""
    client = _tool('mariadb', trusted, MARIADB_CANDIDATES)
    result = run([client, '-N', '-B', 'taransvar', '-e', ACCOUNTING_SQL], 10)
    if result['exit_code'] != 0:
        raise ValueError('Hotspot accounting is unavailable')
    fields = result['output'].split()
    if len(fields) != 2:
        raise ValueError('Unexpected accounting answer')
    users, age = int(fields[0]), int(fields[1])
    if users < 0 or (users and age < 0):
        raise ValueError('Invalid accounting answer')
    return users, age
