# Special managed servers in the TaraSec app

A special server is one that does not run TaraSec itself, but belongs to the
installation and needs the same care: the AI server, the mail server, the log
archive. `misc/setup_managed_server.sh` gives it a small service that the app
can connect to.

Servers that run full TaraSec do not need this, whether or not they are
gateways. The app manages them through the web service they already have.

This service only shows status so far. The operations agent (repairs, updates,
command approvals) does not run on special servers yet.

It reports on software that is already installed. It does not install the mail
server, dispatcher or log receiver itself.

## Install

Run from a full checkout:

```sh
sudo bash misc/setup_managed_server.sh --list-roles
sudo bash misc/setup_managed_server.sh --role ai-global-threat --role ai-assistance \
    --set ai-dispatcher.model_url=http://MODEL_SERVER:11434
sudo tarasec-server pair
```

### How the phone reaches the server

By default the service uses the server's NetBird address. A phone reaches it with
NetBird on, or through a TaraSec gateway or hotspot that routes to it. A
stand-alone unit does not need NetBird: give the address your phone can reach,
and repeat `--bind` for several ways in.

```sh
sudo bash misc/setup_managed_server.sh --role log-archive --bind LOCAL_ADDRESS --bind HOTSPOT_ADDRESS
```

The app keeps using the address you connect with. It does not switch between
them yet; connecting through a second address adds a second entry. An address that is down (VPN off, hotspot
stopped) is retried and does not stop the others.

### Connect the phone

`sudo tarasec-server pair` prints the address and a one-time code. In the app:
**My units > Add a unit or server**, enter the address, then the code. The app
recognises the kind of server itself and lists it with your other units. For
older app versions, open the printed page on the phone and press **Open in
TaraSec app**; those show the server under Alerts instead.

One server can have several roles. Run the installer again without options to upgrade: the
configuration, certificate and paired phones are kept. Giving `--role` again
replaces the list of roles.

| Role | Watches |
|---|---|
| `ai-global-threat` | The AI that assesses threats across all member networks: last answer, failed calls |
| `ai-assistance` | The AI that helps each server with its own operations and threats: last answer, failed calls |
| `ai-dispatcher` | Shared part of the AI roles (dispatcher, model server). Included automatically, so one fault gives one alert |
| `mail-server` | Mail service, SMTP, queue, and the TaraSec mail relay if there is one |
| `log-archive` | Receiver, port, whether logs keep arriving, archive disk |

Every server also reports disk, memory, load, failed services and pending restart.

Threat assistance is only checked once `ai-assistance.threat_path` is set to the
dispatcher path those questions use. Checks whose setting is missing are left
out, and the installer names them.

## What the phone gets

- `GET /server-info`: the server's name and kind, without signing in.
- `POST /pair-app`: pairing from the app. It sends `nonce` and `proof`, never the
  code: HMAC-SHA256 with the SHA-256 (hex) of the code as key, over the lines
  `tarasec-pair-v1`, `app`, nonce and the pin of the certificate the phone saw. A server in
  between has another certificate, so it is refused. The reply is proved the same
  way (`server`, nonce, pin, token, name).
- `GET /notifications`: the same feed as the AI server's alerts, so **☰ → Alerts**
  in the current app works. A change is announced after three checks in a row (about
  three minutes), and so is the recovery. A newly connected phone causes a full
  summary, which also warns the owner about a phone they did not connect.
- `GET /server-status`: the latest result of every check, as
  `tarasec.server_status.v1`. States are `ok`, `warn`, `fail` and `unknown`.
  `stale` is true when the checks have stopped. Needs an app version that shows it.

A server that is off or unreachable cannot send an alert. The app then shows an
error for it under Alerts, but makes no sound.

## Security

- The checks run as root without network input. The web service runs as its own
  user, and can only read the results.
- It listens only on the chosen private addresses (NetBird by default) and refuses public ones.
  The installer does not change the firewall.
- A pairing code works once, for 10 minutes. Only hashes of codes and tokens are
  stored. The app pins the server's certificate.
- Phones can only read. There are no remote commands and no replies.
- Log lines, addresses and settings are never sent, only states, counts and ages.

`sudo tarasec-server devices` lists phones, and `sudo tarasec-server revoke ID`
disconnects one. `--remove` uninstalls and keeps configuration and phones.

## Add a role

Put one JSON file in `misc/managed_server/roles/` (shared) or
`/etc/tarasec-server/roles/` (this server only). No code changes are needed:

```json
{
  "schema": 1,
  "name": "backup-server",
  "title": "Backup server",
  "description": "keeps copies of the other servers",
  "settings": {"path": {"help": "backup directory", "default": "/srv/backup"}},
  "checks": [
    {"id": "disk", "title": "Backup disk", "kind": "disk", "path": "{path}", "warn": 80, "fail": 92},
    {"id": "latest", "title": "Latest backup", "kind": "file_age", "path": "{path}/latest", "warn": 1560, "fail": 2880}
  ]
}
```

| Kind | Fields (limits are `warn` and `fail`) |
|---|---|
| `unit` | `unit`: the service is active |
| `http` | `url`, `expect`: list of accepted HTTP codes (default 200) |
| `tcp` | `port`, `host` |
| `file_age` | `path`; minutes since last written |
| `disk` | `path`; percent used |
| `journal` | `unit`, `pattern`, `minutes`; number of matching log lines |
| `journal_last` | `unit`, `pattern`; minutes since the latest matching line |
| `mail_queue` | number waiting, and `warn_hours`/`fail_hours` for the oldest |
| `memory`, `load`, `failed_units`, `reboot` | none needed |

`requires` includes another role. A setting with `"from": "role.setting"` borrows
one from it. `detect_unit` finds the service by pattern if exactly one matches.
There is deliberately no kind that runs a command.

Test: `python3 tests/managed_server_test.py`
