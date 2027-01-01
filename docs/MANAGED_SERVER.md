# Special managed servers in the TaraSec app

A special server is one that does not run TaraSec itself, but belongs to the
installation and needs the same care: the AI server, the mail server, the log
archive. `misc/setup_managed_server.sh` gives it a small service that the app
can connect to.

Servers that run full TaraSec do not need this, whether or not they are
gateways. The app manages them through the web service they already have.

It shows status, and can suggest repairs that run after you approve them on your
phone (see [Server operations](#server-operations)). The TaraSec operations agent
itself does not run here: its checks expect the TaraSec database, kernel module
and reporter.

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

- `POST /test-alert`: queues a test alert, which then travels the same way as a real one.

**Phone alerts must arrive.** Every server has the check "Phone alerts". It is red
when no phone is connected, when no connected phone has ever fetched its alerts,
and when the last fetch is an hour old (yellow after 30 minutes). Opening the
server in the app does not count. The app tries every 15 minutes, but Android can
hold it back while the phone sleeps, so let TaraSec run without battery
limits. This check is shown as a dot and never sent as an alert, because the
alert would not arrive.

Other programs on the server can send the owner a message:

```
sudo tarasec-server notify action "Restart the mail server" "Why, and what to do."
```

The level is `action`, `upgrade` or `info`. `sudo tarasec-server devices` shows
when each phone last fetched its alerts.

A server that is off or unreachable cannot send an alert. The app then shows an
error for it under Alerts, but makes no sound.

## Status dots on the DB server

Full TaraSec servers send a status report to the DB server every minute, and
Gatekeeper and the app show it as dots. A special server can do the same:

```
sudo bash misc/setup_managed_server.sh --report-to http://DB-SERVER/script/statusReport.php
sudo tarasec-server status        # last line: "DB server report: OK (...)"
```

1. On the DB server, add this server's address as a router: Gatekeeper, the
   owner's partner, **Add router**, netmask 255.255.255.255, category
   **Administrative**. Until then the DB server answers `unregistered router`,
   and `tarasec-server status` shows that.
2. The report has the usual `df`, `ld`, `cpuCount`, `mem`, `bootReq` and
   `srvcNtOk` fields, so those dots work as on any server. `na` lists the
   fields that do not apply here (tarakernel, taralink, cron, SQL, updates,
   TaraSec upgrade, ...), and the DB server shows no dot and no issue for
   them. `checks` holds every check of the server's roles, one dot each (ok
   green, warn or unknown yellow, fail red).
   Any server can use `na` the same way for a field that does not apply to it.
3. Sending runs after the checks, at most 15 s. A failed send never stops the
   checks or the phone alerts.

**Failed AI requests are red.** On an AI server, the check "AI requests handled
wrongly" fails after one 5xx answer from the dispatcher in the last 60 minutes,
or after one diagnostic result the dispatcher refused (404 or 409 on
`/reports/<id>/evidence`). Each one is a request a node or the DB server did
not get answered and has to be found and fixed. The detail says out of how many AI
requests, for example "1 of 125 in the last 60 min" (a `journal` check's
optional `of` pattern counts the total).

**An outage that is over is not red.** With `"outages": true`, a `journal` check with `of`
leaves out the failures of a finished outage: 3 or more failures, each at most 30
minutes after the one before, with at least half of the calls failing. It is over after
2 good calls and 5 minutes without a failure. The detail still says when it ended.
Single failures stay red for the hour.

## Server operations

Off until you turn it on:

```sh
sudo tarasec-server operations inspect   # show problems and suggested repairs, change nothing
sudo tarasec-server operations approve   # also run a repair after you approve it on a phone
sudo tarasec-server operations auto      # run repairs by itself and tell you; a server restart still asks
sudo tarasec-server operations off
```

Every minute, failed services and failing checks become cases. A case is closed
only when a fresh check no longer finds the problem, never because a command
succeeded. Missing or old results neither open nor close a case.

Repairs come from a fixed list in `server_operations.py`. No AI and no text from
the network can add a command:

| Problem | Suggested repair |
|---|---|
| A service has failed, or a service of a role is not running | Restart it |
| A restart of the server is pending | Restart the server |
| The disk is filling up | Delete downloaded packages, or the oldest system logs, when there is enough to gain |
| Anything else | None: the case is marked as needing a person |

In mode `approve`, each suggestion must be approved separately, within 24 hours.
"No" hides it for a day, "never" for good on this case. A repair that was
interrupted is not repeated by itself.

In mode `auto`, the server runs the repair itself once the problem has lasted
two minutes, one repair at a time, and waits three minutes for a fresh check
before the next try. Repairs not yet tried on the case come first. Each repair
is announced on the phone ("Repaired: …", or "… did not work"). Restarting the
whole server takes every service down for minutes, so it still waits for your
approval on an allowed phone.

In both modes, after three attempts in a day the case needs a person.

### Allow a phone to approve

A connected phone can see cases but not approve. The app shows a code for its
own approval key; run `sudo tarasec-server allow CODE` on the server.

The phone signs every decision together with the command it showed, and the key
never leaves the phone. The root program checks the signature, so the web
service cannot approve or change anything, even if it is taken over.

- `GET /operations`: mode, cases and open questions, as `tarasec.server_operations.v1`.
- `POST /operations/key`: `key`, the phone's P-256 public key (base64 SPKI).
- `POST /operations/decision`: `ask`, `choice` (`run`, `no`, `never`) and `signature`,
  ECDSA with SHA-256 over the lines `tarasec-decision-v1`, certificate pin, ask id,
  SHA-256 (hex) of the command with a zero byte after each part, and choice.

What was run is in `journalctl -u tarasec-server-operations`. Command output is
not kept or sent.

## Security

- The checks run as root without network input. The web service runs as its own
  user, and can only read the results.
- It listens only on the chosen private addresses (NetBird by default) and refuses public ones.
  The installer does not change the firewall.
- A pairing code works once, for 10 minutes. Only hashes of codes and tokens are
  stored. The app pins the server's certificate.
- Phones can only read, unless you turn on server operations and allow the phone. Even then they can only
  answer questions about the fixed repairs above.
- Log lines, addresses and settings are never sent, only states, counts and ages.

`sudo tarasec-server devices` lists phones, and `sudo tarasec-server revoke ID`
disconnects one and ends its approvals. `--remove` uninstalls and keeps configuration and phones.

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
| `summary` | `path`, `item`, `max_age` (minutes, default 30): state and text of one item of a JSON summary another program writes, e.g. the AI dispatcher's request counts and answer quality |

Any check can add `"always": true`: the phone shows it even when it is ok. It hides
other ok lines. The AI dispatcher role uses this for "AI requests" and "AI answer
quality" once its `quality_file` setting points at the dispatcher's summary.

`requires` includes another role. A setting with `"from": "role.setting"` borrows
one from it. `detect_unit` finds the service by pattern if exactly one matches.
There is deliberately no kind that runs a command.

Test: `python3 tests/managed_server_test.py && python3 tests/server_operations_test.py`
