#!/usr/bin/env python3
"""Opt-in trial and boot guard for an existing gateway with a spare Wi-Fi NIC."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time

HERE = Path(__file__).resolve().parent
CONF = Path('/etc/tarasec/gateway-hotspot.json')
TOOL = '/usr/local/sbin/tarasec-gateway-hotspot'
UNIT = 'tarasec-gateway-hotspot'
DEADMAN = UNIT + '-rollback'
DNS = 'tarasec-hotspot-dns'
SERVICE_FILE = Path('/etc/systemd/system/' + UNIT + '.service')
OUTAGE_SECONDS = 120  # how long the portal may be away before the hotspot is switched off
TRIAL_SECONDS = 900  # installation plus the five-minute trial, with margin
TABLE = 'inet tarasec_guest'
READY = Path('/run/tarasec-guest-trial')
BLOCKED = ('0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, '
           '172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3')


def run(*args, check=True, data=None, timeout=30):
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                          check=check, timeout=timeout)


def validate(c):
    names = [c[k] for k in ('wifi', 'wan', 'control')]
    if len(set(names)) != 3 or not all(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', n) for n in names):
        raise ValueError('Expected three distinct interface names')
    addr = ipaddress.IPv4Interface(c['address'])
    if '/' not in c['address'] or str(addr) != c['address'] or addr.network.prefixlen != 24 or addr.ip != addr.network.network_address + 1:
        raise ValueError('The portal requires a .1/24 gateway')
    if not any(addr.ip in ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Use a private Wi-Fi subnet')
    if c['demo'] and ipaddress.IPv4Address(c['demo']) in addr.network:
        raise ValueError('Demo destination overlaps Wi-Fi')
    return addr


def rules(c):
    addr = validate(c)
    wifi, wan = c['wifi'], c['wan']
    demo = ''
    if c['demo']:
        demo = f'oifname "{c["control"]}" ip daddr {c["demo"]} tcp dport {{ 80, 443 }} return'
    # An empty lease blocks all forwarding. A return still traverses openNDS.
    return f'''\
add table {TABLE}
delete table {TABLE}
table {TABLE} {{
    set ready {{ type ifname; flags timeout; timeout 15s; }}
    chain guest_input {{
        type filter hook input priority -20; policy accept;
        iifname != "{wifi}" return
        meta nfproto ipv4 udp sport 68 udp dport 67 return
        ip saddr {addr.network} ip daddr {addr.ip} udp dport 53 return
        ip saddr {addr.network} ip daddr {addr.ip} tcp dport {{ 53, 2050, 8080 }} return
        drop
    }}
    chain outgoing {{
        {demo}
        oifname != "{wan}" drop
        ip daddr {{ {BLOCKED} }} drop
        return
    }}
    chain transit {{
        type filter hook forward priority -20; policy accept;
        iifname != "{wifi}" return
        ip saddr {{ {addr.network.network_address}, {addr.ip}, {addr.network.broadcast_address} }} drop
        ip saddr {addr.network} iifname @ready goto outgoing
        drop
    }}
}}
'''


def profile(c):
    return 'tarasec-hotspot-' + c['wifi']


def ports(c, remove=False):
    # The existing iptables INPUT policy may drop traffic after our inet chain.
    for proto, numbers in [('udp', '53,67'), ('tcp', '53,2050,8080')]:
        rule = ['INPUT', '-i', c['wifi'], '-p', proto, '-m', 'multiport', '--dports', numbers,
                '-m', 'comment', '--comment', UNIT, '-j', 'ACCEPT']
        exists = run('iptables', '-w', '5', '-C', *rule, check=False).returncode == 0
        if remove and exists:
            run('iptables', '-w', '5', '-D', *rule)
        elif not remove and not exists:
            run('iptables', '-w', '5', '-I', *rule)


def guard(c):
    run('nft', '-f', '-', data=rules(c))
    ports(c)


def stop(c):
    READY.unlink(missing_ok=True)
    run('nft', 'flush', 'set', *TABLE.split(), 'ready', check=False)
    run('nmcli', 'connection', 'down', 'id', profile(c), check=False)
    ports(c, remove=True)
    # Keep the closed guard if NetworkManager could not disconnect.


def check_path(c):
    route = run('ip', '-4', 'route', 'get', '1.1.1.1').stdout
    if ' dev ' + c['wan'] + ' ' not in route:
        raise RuntimeError('Unexpected Internet uplink')
    if c.get('peer'):
        route = run('ip', 'route', 'get', c['peer']).stdout
        if ' dev ' + c['peer_if'] + ' ' not in route:
            raise RuntimeError('SSH return path changed')


def portal_status(wait=8):
    # ndsctl exits 4 while another ndsctl call holds its lock, which the session
    # watcher does often. Only that is retried, and for less time than the
    # forwarding lease lasts.
    deadline = time.monotonic() + wait
    while True:
        result = run('ndsctl', 'status', check=False, timeout=5)
        if result.returncode != 4 or time.monotonic() >= deadline:
            result.check_returncode()
            return result.stdout
        time.sleep(0.25)


def portal_slow(error):
    return 'ndsctl' in (getattr(error, 'cmd', None) or ()) and (
        isinstance(error, subprocess.TimeoutExpired) or getattr(error, 'returncode', None) == 4)


def health(c):
    check_path(c)
    if c['wifi'] not in portal_status():
        raise RuntimeError('Portal is not serving this interface')
    if c['address'] not in run('ip', '-4', 'addr', 'show', 'dev', c['wifi']).stdout.split():
        raise RuntimeError('Hotspot address is missing')
    for unit in ('apache2', 'opennds', 'tarasec-wifi-session-watch', 'tarasec-access'):
        run('systemctl', 'is-active', '--quiet', unit)
    run('nft', 'list', 'set', 'ip', 'nds_filter', 'walledgarden')
    if 'hook forward' not in run('nft', 'list', 'table', 'ip', 'nds_filter').stdout:
        raise RuntimeError('openNDS forwarding hook missing')


def survive_reboot():
    # A hotspot that runs outside a trial is in use: it must come back after a reboot.
    # Only rollback, or the owner disabling the service, switches it off for good.
    if READY.exists() or run('systemctl', 'is-active', '--quiet', DEADMAN + '.timer', check=False).returncode == 0:
        return
    if run('systemctl', 'is-enabled', '--quiet', UNIT, check=False).returncode:
        done = run('systemctl', 'enable', UNIT, DNS, check=False).returncode == 0
        print('This hotspot now starts at boot. To switch it off: sudo ' + TOOL + ' rollback' if done
              else 'Could NOT set this hotspot to start at boot.', flush=True)


def used_after_trial(c):
    # NetworkManager records when the profile was last up. Later than the trial
    # could last means that someone started the hotspot to use it.
    stamp = run('nmcli', '-g', 'connection.timestamp', 'connection', 'show', 'id', profile(c), check=False)
    value = stamp.stdout.strip()
    return stamp.returncode == 0 and value.isdigit() and int(value) > CONF.stat().st_mtime + TRIAL_SECONDS


def refresh():
    """The upgrade's runtime step: update the installed tool on an existing hotspot.

    Tools without survive_reboot left a hotspot off after a reboot unless the trial was
    confirmed within five minutes. When such a tool is replaced, a hotspot that was in
    use is switched on again, once. After that the owner's choice stands.
    """
    tool = Path(TOOL)
    if not CONF.exists() or not tool.exists():
        return
    if READY.exists():
        print('A hotspot trial is running; its tool is updated by the next upgrade.')
        return
    c = json.loads(CONF.read_text())
    validate(c)
    start = False
    if 'def survive_reboot' not in tool.read_text() and \
            run('systemctl', 'is-enabled', '--quiet', UNIT, check=False).returncode:
        if used_after_trial(c):
            run('systemctl', 'enable', UNIT, DNS)
            start = run('systemctl', 'is-active', '--quiet', UNIT, check=False).returncode != 0
        else:
            # Never used after its trial: nothing needs its DNS service, which can only fail.
            run('systemctl', 'disable', '--now', DNS, check=False)
            run('systemctl', 'reset-failed', DNS, check=False)
    if not SERVICE_FILE.exists() or SERVICE_FILE.read_text() != SERVICE:
        SERVICE_FILE.write_text(SERVICE)
        run('systemctl', 'daemon-reload')
    run('install', '-m', '0755', str(Path(__file__).resolve()), TOOL)
    if start:
        # Not waited for: a hotspot that cannot start is reported as a failed service.
        run('systemctl', 'start', '--no-block', UNIT)
        print('The hotspot was in use before a reboot switched it off. It is starting, and now starts at boot.')


def monitor(c):
    for attempt in range(31):
        try:
            health(c)
            break
        except (RuntimeError, subprocess.SubprocessError):
            if attempt == 30:
                raise
            time.sleep(2)
    survive_reboot()
    failing = None
    while True:
        if not READY.exists():
            c.pop('peer', None)
        try:
            health(c)
            run('nft', '-f', '-', data=f'flush set {TABLE} ready\nadd element {TABLE} ready {{ "{c["wifi"]}" }}\n')
            if failing is not None:
                print('The hotspot works again.', flush=True)
            failing = None
        except (RuntimeError, subprocess.SubprocessError) as error:
            # openNDS answers one request at a time and is restarted by updates, as is
            # Apache. Guests wait meanwhile: a slow answer lets the forwarding lease run
            # out, any other fault closes it now. Only a lasting fault ends the hotspot.
            if not portal_slow(error):
                run('nft', 'flush', 'set', *TABLE.split(), 'ready', check=False)
            now = time.monotonic()
            if failing is None:
                failing = now
                print(f'Hotspot check failed, trying again: {error}', flush=True)
            if now - failing >= OUTAGE_SECONDS:
                raise
        time.sleep(4)


def preflight(c):
    network = validate(c).network
    check_path(c)
    for route in json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all').stdout):
        dst = route.get('dst', 'default')
        if dst != 'default' and network.overlaps(ipaddress.ip_network(dst, strict=False)):
            raise RuntimeError(f'Conflicting route: {dst}')
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,15}', c['ssid']):
        raise ValueError('Use a short SSID suffix')
    state = run('nmcli', '-g', 'GENERAL.STATE', 'device', 'show', c['wifi']).stdout.split()
    if not state or state[0] != '30':
        raise RuntimeError('Use a disconnected NetworkManager Wi-Fi adapter')
    run('iw', 'dev', c['wifi'], 'info')
    if c['demo']:
        route = run('ip', 'route', 'get', c['demo']).stdout
        if ' dev ' + c['control'] + ' ' not in route:
            raise RuntimeError('Demo destination must route through the control interface')
    if profile(c) in run('nmcli', '-g', 'NAME', 'connection', 'show').stdout.splitlines():
        raise RuntimeError('Refusing to replace an existing profile')
    if run('systemctl', 'is-active', '--quiet', 'opennds', check=False).returncode == 0:
        raise RuntimeError('Existing portal detected')
    if (CONF.parent / 'hotspot-dns.conf').exists() or Path('/etc/config/opennds').exists():
        raise RuntimeError('This trial requires a new hotspot')
    for file in ['agent-enrollment.json', 'gatekeeper-google.php']:
        if not (CONF.parent / file).stat().st_size:
            raise RuntimeError('Incomplete management enrollment')
    run('mysql', 'taransvar', '-e', 'SELECT username FROM hotspotSubscriber LIMIT 0; '
        'SELECT deviceKey FROM hotspotSubscriberDevice LIMIT 0; SELECT isAdmin FROM user LIMIT 0')
    rows = run('mysql', '-NB', 'taransvar', '-e',
               f"SELECT COUNT(*) FROM access WHERE ip LIKE '{str(network.network_address).rsplit('.',1)[0]}.%'").stdout.strip()
    if rows != '0':
        raise RuntimeError('Review existing authorizations for this subnet')
    if run('nft', 'list', 'table', *TABLE.split(), check=False).returncode == 0:
        raise RuntimeError('Existing guest guard detected')
    run('nft', '-c', '-f', '-', data=rules(c))
    marker = CONF.parent / 'hotspot-manager-auth-ready'
    if not marker.exists() or not marker.stat().st_size:
        if input('Have you tested Google sign-in and Authenticator for this manager? [y/N] ').lower() not in ('yes', 'y'):
            raise RuntimeError('Complete manager enrollment before starting Wi-Fi')
        marker.write_text('Confirmed by gateway operator ' + time.ctime() + '\n')
        marker.chmod(0o600)


SERVICE = f"""[Unit]
Description=TaraSec guarded gateway hotspot
After=NetworkManager.service netfilter-persistent.service nftables.service mercusys-wifi.service
Wants=NetworkManager.service tarasec-hotspot-dns.service
Before=opennds.service tarasec-hotspot-dns.service

[Service]
Type=simple
ExecStartPre={TOOL} boot
ExecStart={TOOL} monitor
ExecStopPost={TOOL} stop
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""


def trial(c, ssid):
    preflight(c)
    run('install', '-m', '0755', str(Path(__file__).resolve()), TOOL)
    CONF.write_text(json.dumps(c))
    SERVICE_FILE.write_text(SERVICE)
    run('systemctl', 'daemon-reload')
    try:
        guard(c)
        run('install', '-m', '0755', str(HERE / 'opennds_demo_no_offload.sh'),
            '/usr/local/sbin/tarasec-opennds-demo-no-offload')
        dropin = Path('/etc/systemd/system/opennds.service.d')
        dropin.mkdir(exist_ok=True)
        (dropin / 'tarasec-demo-no-offload.conf').write_text(
            '[Service]\nExecStartPost=/usr/local/sbin/tarasec-opennds-demo-no-offload\n')
        run('systemctl', 'daemon-reload')
        # The profile is never allowed to autoconnect, including during installation.
        subprocess.run(['perl', str(HERE / 'setupWifiNicAsHotspot.pl'), c['wifi'], ssid,
                        c['address'], '--guarded-gateway'], check=True)
        health(c)
        READY.touch()
        run('systemd-run', '--unit=' + DEADMAN, '--on-active=5m', TOOL, 'rollback')
        run('systemctl', 'start', UNIT)
        time.sleep(5)
        run('systemctl', 'is-active', '--quiet', UNIT)
        print('Within five minutes, verify a new SSH connection and portal, then run sudo ' + TOOL + ' confirm')
    except BaseException:
        run('systemctl', 'stop', UNIT, check=False)
        stop(c)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['plan', 'trial', 'confirm', 'rollback', 'boot', 'monitor', 'stop', 'refresh'])
    parser.add_argument('--wifi')
    parser.add_argument('--wan')
    parser.add_argument('--control', default='wt0')
    parser.add_argument('--address', default='192.168.50.1/24')
    parser.add_argument('--demo', help='One approved control-network IPv4 host, TCP 80 and 443')
    parser.add_argument('--ssid', default='guest')
    parser.add_argument('--peer', help='Current SSH client IP for return-route verification')
    args = parser.parse_args()
    if args.action in ('trial', 'plan'):
        if not args.wifi or not args.wan:
            parser.error('Specify --wifi and --wan')
        c = {k: getattr(args, k) for k in ('wifi', 'wan', 'control', 'address', 'demo', 'peer', 'ssid')}
        validate(c)
        if args.action == 'plan':
            print(rules(c))
            return
        if args.peer:
            c['peer_if'] = run('ip', 'route', 'get', str(ipaddress.ip_address(args.peer))).stdout.split(' dev ')[1].split()[0]
        if CONF.exists() or Path(TOOL).exists():
            parser.error('Already staged. Inspect the existing installation before replacing it.')
        trial(c, args.ssid)
        return
    if args.action == 'refresh':
        refresh()
        return
    c = json.loads(CONF.read_text())
    validate(c)
    if args.action == 'boot':
        if not READY.exists():
            guard(c)
            run('nmcli', 'connection', 'up', 'id', profile(c), timeout=65)
    elif args.action == 'monitor':
        monitor(c)
    elif args.action == 'stop':
        stop(c)
    elif args.action == 'rollback':
        run('systemctl', 'disable', '--now', UNIT)
        stop(c)
        # Without the hotspot its DNS service can only fail at boot. Starting UNIT starts it too.
        run('systemctl', 'disable', '--now', DNS, check=False)
    elif args.action == 'confirm':
        if not READY.exists():
            parser.error('No pending trial')
        health(c)
        run('systemctl', 'is-active', '--quiet', UNIT)
        run('systemctl', 'is-active', '--quiet', DEADMAN + '.timer')
        run('systemctl', 'enable', UNIT, DNS)
        run('systemctl', 'stop', DEADMAN + '.timer')
        READY.unlink(missing_ok=True)
        print('Hotspot confirmed. The guard will start the AP at boot.')


if __name__ == '__main__':
    main()
