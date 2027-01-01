"""Checks, alerts, pairing and web service of misc/managed_server. Runs without root or systemd."""
import html
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1] / "misc"
sys.path.insert(0, str(ROOT / "managed_server"))
import managed_server as ms


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        for name in ("ETC", "STATE", "WEB"):
            (self.dir / name).mkdir()
            self.patch(name, self.dir / name)
        self.patch("LIB", ROOT / "managed_server")
        (ms.ETC / "roles").mkdir()

    def patch(self, name, value):
        patcher = mock.patch.object(ms, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def config(self, roles=("log-archive",), **settings):
        value = {"schema": 1, "name": "box", "bind": ["127.0.0.1"], "port": 0, "roles": list(roles), "settings": settings}
        (ms.ETC / "config.json").write_text(json.dumps(value))
        return value


class Roles(Base):
    def test_shipped_roles_are_valid(self):
        self.assertEqual([r["name"] for r in ms.all_roles()],
                         ["ai-assistance", "ai-dispatcher", "ai-global-threat", "log-archive", "mail-server", "vm-host"])

    def test_ai_roles_share_the_dispatcher_once(self):
        self.assertEqual(ms.expand_roles(["ai-global-threat", "ai-assistance"]),
                         ["ai-dispatcher", "ai-global-threat", "ai-assistance"])

    def test_owner_role_is_added_by_one_file_and_bad_ones_are_refused(self):
        role = {"schema": 1, "name": "backup", "title": "Backup", "checks": [
            {"id": "disk", "title": "Disk", "kind": "disk", "path": "/"}]}
        path = ms.ETC / "roles/backup.json"
        path.write_text(json.dumps(role))
        self.assertEqual(ms.load_role("backup")["title"], "Backup")
        for change in ({"kind": "shell"}, {"path": "{nope}"}, {"id": "Bad Id"}, {"pattern": "("}):
            path.write_text(json.dumps({**role, "checks": [{**role["checks"][0], **change}]}))
            with self.assertRaises(ms.ConfigError, msg=change):
                ms.load_role("backup")
        path.write_text(json.dumps({**role, "requires": ["backup"]}))
        with self.assertRaises(ms.ConfigError):
            ms.expand_roles(["backup"])
        with self.assertRaises(ms.ConfigError):
            ms.load_role("../config")

    def test_settings_are_filled_and_optional_checks_skipped(self):
        role = ms.load_role("ai-assistance")
        settings = {"ai-dispatcher.dispatcher_unit": "d.service"}
        filled = {c["id"]: ms.fill(c, role, settings) for c in role["checks"]}
        self.assertEqual(filled["operations_last"]["unit"], "d.service")
        self.assertRegex('x "POST /assessment/prediction HTTP/1.1" 200 -', filled["operations_last"]["pattern"])
        self.assertRegex('x "POST /assessment/prediction HTTP/1.1" 503 -', filled["operations_failed"]["pattern"])
        self.assertIsNone(filled["threat_last"])


class Configure(Base):
    def test_only_private_addresses(self):
        for good in ("100.68.1.2", "10.0.0.1", "127.0.0.1"):
            self.assertEqual(ms.check_bind(good), good)
        for bad in ("0.0.0.0", "8.8.8.8", "224.0.0.1", "::1", "", "host"):
            with self.assertRaises(ms.ConfigError, msg=bad):
                ms.check_bind(bad)

    def test_rerun_keeps_choices_and_unknown_settings_are_refused(self):
        with mock.patch.object(ms, "detect_unit", return_value="d@x.service"):
            first = ms.configure("box", ["10.0.0.1"], None, ["ai-global-threat"], ["ai-dispatcher.model_url=http://10.0.0.2:1"])
            self.assertEqual(ms.configure(None, None, None, [], []), first)
            self.assertEqual(first["settings"]["ai-dispatcher.dispatcher_unit"], "d@x.service")
            with self.assertRaises(ms.ConfigError):
                ms.configure(None, None, None, [], ["ai-dispatcher.nope=1"])

    def test_required_setting(self):
        with mock.patch.object(ms, "detect_unit", return_value=None), mock.patch("sys.stderr"):
            with self.assertRaisesRegex(ms.ConfigError, "dispatcher_unit"):
                ms.configure("box", ["10.0.0.1"], None, ["ai-assistance"], [])
        self.assertFalse((ms.ETC / "config.json").exists())


class Checks(Base):
    def test_file_age_and_disk(self):
        path = self.dir / "log"
        self.assertEqual(ms.check_file_age({"path": path})[0], "fail")
        path.touch()
        self.assertEqual(ms.check_file_age({"path": path})[0], "ok")
        os.utime(path, (1, time.time() - 1200))
        self.assertEqual(ms.check_file_age({"path": path})[0], "warn")
        self.assertEqual(ms.check_disk({"path": "/", "warn": 0, "fail": 101})[0], "warn")

    def test_journal(self):
        lines = f"{time.time() - 1300:.6f} h u[1]: good\n{time.time() - 3000:.6f} h u[1]: good\n"
        with mock.patch.object(ms, "command", return_value=lines):
            self.assertEqual(ms.check_journal({"unit": "a", "pattern": "good", "warn": 2}), ("warn", "2 in the last 60 min"))
            self.assertEqual(ms.check_journal_last({"unit": "a", "pattern": "good"}), ("warn", "21 min ago"))
            self.assertEqual(ms.check_journal_last({"unit": "a", "pattern": "bad"})[0], "fail")
        self.assertEqual(ms.check_unit({"unit": "--all"})[0], "unknown")

    def calls(self, *events):
        """State and detail of a role's check for calls (minutes ago, HTTP status)."""
        check = next(c for c in ms.load_role("ai-dispatcher")["checks"] if c["id"] == "failed_requests")
        now = time.time()
        text = "".join(f'{now - m * 60:.6f} h p[1]: 1.2.3.4 - - [x] "POST /assessment/prediction HTTP/1.1" {code} -\n'
                       for m, code in sorted(events, reverse=True))
        with mock.patch.object(ms, "command", return_value=text):
            return ms.check_journal({**check, "unit": "d"})

    def test_finished_outage_is_not_red_but_a_running_one_is(self):
        outage = [(m, 504) for m in range(25, 400, 10)]
        self.assertEqual(self.calls(*outage)[0], "fail")                            # no good call yet
        self.assertEqual(self.calls(*outage, (8, 200))[0], "fail")                  # one may be luck
        state, detail = self.calls(*outage, (8, 200), (4, 200))
        self.assertEqual(state, "ok")
        self.assertRegex(detail, r"^0 of 6 in the last 60 min, not counting an outage that ended \d\d:\d\d UTC$")
        self.assertEqual(self.calls((58, 504), (70, 504), (80, 504), (30, 200), (20, 200))[0], "ok")    # only its end is left
        self.assertEqual(self.calls((3, 504), (6, 504), (9, 504), (2, 200), (1, 200))[0], "fail")       # too soon to tell

    def test_failures_that_are_not_an_outage_stay_red(self):
        good = [(m + 0.5, 200) for m in range(1, 60)]
        self.assertEqual(self.calls((30, 504), *good)[0], "fail")
        self.assertEqual(self.calls((20, 504), (30, 504), (40, 504), (50, 504), *good)[0], "fail")      # a recurring fault
        state, detail = self.calls((100, 504), (90, 504), (80, 504), (70, 200), (65, 200), (10, 503), *good)
        self.assertEqual((state, detail), ("fail", "1 of 60 in the last 60 min"))                       # a new one afterwards

    def test_summary_item(self):
        path = self.dir / "quality.json"
        check = {"path": path, "item": "quality"}
        self.assertEqual(ms.check_summary(check), ("unknown", "no summary"))
        path.write_text(json.dumps({"generated": time.time(), "items": {"quality": {"state": "warn", "detail": "5% off\ntopic"}}}))
        self.assertEqual(ms.check_summary(check), ("warn", "5% off topic"))
        self.assertEqual(ms.check_summary(dict(check, item="requests")), ("unknown", "no summary"))
        path.write_text(json.dumps({"generated": time.time() - 3600, "items": {"quality": {"state": "ok", "detail": "x"}}}))
        self.assertEqual(ms.check_summary(check), ("unknown", "summary is 60 min old"))
        path.write_text(json.dumps({"generated": time.time(), "items": {"quality": {"state": "great", "detail": "x"}}}))
        self.assertEqual(ms.check_summary(check)[0], "unknown")

    def test_always_shown_checks_are_marked(self):
        path = self.dir / "quality.json"
        path.write_text(json.dumps({"generated": time.time(), "items": {
            "requests": {"state": "ok", "detail": "10 in 24 h"}, "quality": {"state": "ok", "detail": "fine"}}}))
        role = ms.load_role("ai-dispatcher")
        result = ms.run_role({**role, "checks": [c for c in role["checks"] if c["kind"] == "summary"]},
                             {"ai-dispatcher.quality_file": str(path)})
        self.assertEqual([(c["id"], c["state"], c.get("always")) for c in result["checks"]],
                         [("requests", "ok", True), ("answer_quality", "ok", True)])
        self.assertEqual(ms.run_role({**role, "checks": [c for c in role["checks"] if c["kind"] == "summary"]}, {})["checks"], [],
                         "without the setting the checks are left out")

    def test_http_and_tcp_no_answer(self):
        self.assertEqual(ms.check_http({"url": "http://127.0.0.1:1/"}), ("fail", "no answer"))
        self.assertEqual(ms.check_http({"url": "file:///etc/passwd"})[0], "unknown")
        self.assertEqual(ms.check_tcp({"port": "1"})[0], "fail")

    def test_mail_queue(self):
        entry = json.dumps({"arrival_time": int(time.time()) - 3 * 3600}).encode()
        for output, code, expected in ((b"", 0, "ok"), (entry, 0, "warn"), (b"", 1, "fail")):
            with mock.patch.object(ms.shutil, "which", return_value="x"), mock.patch.object(
                    ms.subprocess, "run", return_value=subprocess.CompletedProcess([], code, output)):
                self.assertEqual(ms.check_mail_queue({})[0], expected)

    def test_broken_check_does_not_hide_others(self):
        role = {"name": "r", "title": "R", "checks": [
            {"id": "a", "title": "A", "kind": "load"}, {"id": "b", "title": "B", "kind": "disk", "path": "/"}]}
        with mock.patch.dict(ms.CHECKS, load=mock.Mock(side_effect=KeyError("secret")),
                             disk=lambda c: ("ok", "fine")):
            result = ms.run_role(role, {})
        self.assertEqual([c["state"] for c in result["checks"]], ["unknown", "ok"])
        self.assertEqual(result["state"], "unknown")
        self.assertNotIn("secret", json.dumps(result))


class Alerts(Base):
    def run_states(self, *states):
        memory, outbox = {}, {"last": 0, "items": []}
        for number, state in enumerate(states):
            status = {"name": "box", "roles": [{"name": "r", "title": "R", "checks": [
                {"id": "c", "title": "Thing", "state": state, "detail": "d"}]}]}
            memory = ms.update_alerts(status, memory, outbox, 1000 + number)
        return [(i["level"], i["title"]) for i in outbox["items"]]

    def test_failure_and_recovery_once_each(self):
        self.assertEqual(self.run_states("ok", *["fail"] * 5, *["ok"] * 5),
                         [("action", "box: Thing has failed"), ("info", "box: Thing is OK again")])

    def test_blips_are_silent_and_first_run_failure_is_not(self):
        self.assertEqual(self.run_states("ok", "fail", "fail", "ok", "fail", "ok", "ok", "ok"), [])
        self.assertEqual(len(self.run_states("fail", "fail", "fail")), 1)

    def test_ids_grow_even_after_state_loss(self):
        outbox = {"last": 0, "items": []}
        for _ in range(3):
            ms.add_alert(outbox, "info", "t", "x", 5000)
        self.assertEqual([i["id"] for i in outbox["items"]], [5000, 5001, 5002])

    def test_bad_role_is_reported_not_fatal(self):
        self.config(["gone"])
        with mock.patch.object(ms, "SYSTEM", {"name": "system", "title": "Server", "checks": [
                {"id": "disk", "title": "Disk", "kind": "disk", "path": "/"}]}):
            status = ms.collect()
        self.assertEqual(status["roles"][0]["state"], "unknown")


class DbReport(Base):
    """The minute heartbeat to the DB server (script/statusReport.php)."""
    def setUp(self):
        super().setUp()
        self.sent = []
        import http.server

        test = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                test.sent.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = test.answer[1].encode()
                self.send_response(test.answer[0])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.answer = (200, "ok")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_address[1]}/script/statusReport.php"
        self.patch("SYSTEM", {"name": "system", "title": "Server", "checks": [
            {"id": "disk", "title": "Disk", "kind": "disk", "path": "/"}]})

    def test_report_to_is_checked_and_kept(self):
        self.config()
        for bad in ("ftp://x/y", "http://user:pw@x/y", "http:///y", "http://x/y?a=1"):
            with self.assertRaises(ms.ConfigError, msg=bad):
                ms.configure(None, ["10.0.0.1"], None, [], [], report_to=bad)
        self.assertEqual(ms.configure(None, ["10.0.0.1"], None, [], [], report_to=self.url)["report_to"], self.url)
        self.assertEqual(ms.configure(None, None, None, [], [])["report_to"], self.url)
        self.assertNotIn("report_to", ms.configure(None, None, None, [], [], report_to="none"))

    def test_heartbeat_has_the_crontasks_fields_and_every_check(self):
        value = self.config()
        value["report_to"] = self.url
        (ms.ETC / "config.json").write_text(json.dumps(value))
        with mock.patch.object(ms, "command", return_value="fwupd.service loaded failed failed x\n"):
            ms.collect()
        beat = self.sent[0]
        self.assertEqual(beat["role"], "managed_server")
        self.assertRegex(beat["df"], r"^\d+K \d+K \d+K$")
        self.assertRegex(beat["mem"], r"^\d+K/\d+K$")
        self.assertEqual(len(beat["ld"].split()), 3)
        self.assertEqual(beat["srvcNtOk"], "fwupd.service")
        self.assertIn("knl", beat["na"])
        self.assertNotIn("df", beat["na"])
        self.assertNotIn("Server", [c["role"] for c in beat["checks"]])     # df/ld/mem/srvcNtOk cover them
        self.assertIn({"role": "Log archive", "title": "Log receiver"}, [{k: c[k] for k in ("role", "title")} for c in beat["checks"]])
        self.assertTrue(json.loads((ms.STATE / "db_report.json").read_text())["ok"])

    def test_refused_or_unreachable_report_does_not_stop_the_checks(self):
        value = self.config()
        value["report_to"] = self.url
        (ms.ETC / "config.json").write_text(json.dumps(value))
        self.answer = (403, "unregistered router")
        ms.collect()
        report = json.loads((ms.STATE / "db_report.json").read_text())
        self.assertEqual((report["ok"], report["detail"]), (False, "HTTP 403: unregistered router"))
        value["report_to"] = "http://127.0.0.1:9/x"
        (ms.ETC / "config.json").write_text(json.dumps(value))
        self.assertTrue((ms.STATE / "status.json").exists() and ms.collect()["roles"])
        self.assertFalse(json.loads((ms.STATE / "db_report.json").read_text())["ok"])

    def test_failed_ai_requests_are_red_at_once(self):
        role = ms.load_role("ai-dispatcher")
        check = next(c for c in role["checks"] if c["id"] == "failed_requests")
        stamp = f"{time.time() - 60:.6f} h p[1]: "
        lines = (stamp + '1.2.3.4 - - [x] "GET / HTTP/1.1" 401 -\n' +
                 stamp + '1.2.3.4 - - [x] "POST /assessment/prediction HTTP/1.1" 200 -\n')
        with mock.patch.object(ms, "command", return_value=lines):
            self.assertEqual(ms.check_journal({**check, "unit": "d"})[0], "ok")
        for bad in ('1.2.3.4 - - [x] "POST /assessment/prediction HTTP/1.1" 503 -',
                    '1.2.3.4 - - [x] "POST /reports/' + "a" * 32 + '/evidence HTTP/1.1" 404 -'):
            with mock.patch.object(ms, "command", return_value=lines + stamp + bad + "\n"):
                self.assertEqual(ms.check_journal({**check, "unit": "d"}), ("fail", "1 of 2 in the last 60 min"), bad)
        for name in ("ai-global-threat", "ai-assistance"):
            for c in ms.load_role(name)["checks"]:
                if c["id"].endswith("_failed"):
                    self.assertEqual(c["fail"], 1, c["id"])


@unittest.skipUnless(shutil.which("openssl"), "openssl needed")
class Web(Base):
    def setUp(self):
        super().setUp()
        config = self.config()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-subj", "/CN=t", "-keyout", ms.ETC / "server.key", "-out", ms.ETC / "server.crt"],
                       check=True, stderr=subprocess.DEVNULL)
        self.server = ms.make_server(config, "127.0.0.1", ms.Phones(config, ms.certificate_pin()))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.put_status(time.time())

    def put_status(self, when):
        ms.write_json(ms.STATE / "status.json", {"schema": ms.SCHEMA, "name": "box", "generated": int(when),
                                                 "state": "ok", "roles": []})

    def call(self, method, path, body=None, token=None):
        c = http.client.HTTPSConnection("127.0.0.1", self.server.server_address[1], timeout=5,
                                        context=ssl._create_unverified_context())
        c.request(method, path, body, {"Authorization": "Bearer " + token} if token else {})
        r = c.getresponse()
        text = r.read().decode()
        c.close()
        return r.status, text

    def pair(self):
        code, text = self.call("POST", "/pair", "code=" + ms.offer_pairing())
        self.assertEqual(code, 200)
        link = html.unescape(re.search(r'href="(tarasec:[^"]+)"', text)[1])
        return {k: v[0] for k, v in parse_qs(urlsplit(link).query).items()}

    def test_pairing_matches_what_the_app_accepts(self):
        p = self.pair()
        self.assertRegex(p["token"], r"^[A-Za-z0-9_-]{32,128}$")
        self.assertRegex(p["pin"], r"^sha256/[A-Za-z0-9+/]{43}=$")
        self.assertTrue(p["url"].startswith("https://") and p["url"].endswith("/notifications"))
        self.assertEqual(self.call("GET", "/server-status", token=p["token"])[0], 200)
        stored = "".join(f.read_text() for d in (ms.STATE, ms.WEB) for f in d.iterdir())
        self.assertNotIn(p["token"], stored)

    def test_link_uses_the_address_the_phone_reached(self):
        self.assertTrue(self.pair()["url"].startswith("https://127.0.0.1:"))

    def test_missing_address_does_not_stop_the_others(self):
        config = {**self.config(), "bind": ["192.0.2.1", "127.0.0.2"], "port": 18451}
        with mock.patch("sys.stderr"):
            threading.Thread(target=ms.serve, args=(config,), daemon=True).start()
            for _ in range(50):
                try:
                    c = http.client.HTTPSConnection("127.0.0.2", 18451, timeout=5, context=ssl._create_unverified_context())
                    c.request("GET", "/server-status")
                    break
                except OSError:
                    time.sleep(0.1)
            self.assertEqual(c.getresponse().status, 401)

    def test_unknown_callers_get_nothing(self):
        for path in ("/notifications", "/server-status"):
            self.assertEqual(self.call("GET", path)[0], 401)
            self.assertEqual(self.call("GET", path, token="x" * 43)[0], 401)
        self.assertEqual(self.call("GET", "/../etc/passwd")[0], 404)

    def test_code_works_once_and_expires(self):
        code = ms.offer_pairing()
        self.assertEqual(self.call("GET", "/pair?code=" + code)[0], 200)      # looking does not use it up
        self.assertEqual(self.call("POST", "/pair", "code=" + code)[0], 200)
        self.assertEqual(self.call("POST", "/pair", "code=" + code)[0], 403)
        self.assertEqual(self.call("POST", "/pair", "code=" + ms.offer_pairing(time.time() - 700))[0], 403)

    def app_pair(self, code, pin=None, nonce="ab" * 16):
        key = ms.sha(code.replace("-", ""))
        pin = pin or ms.certificate_pin()
        status, text = self.call("POST", "/pair-app", f"nonce={nonce}&proof=" + ms.proof(key, "app", nonce, pin))
        return status, json.loads(text), key

    def test_app_recognises_the_server_and_pairs_without_a_browser(self):
        status, text = self.call("GET", "/server-info")
        self.assertEqual((status, json.loads(text)), (200, {"schema": "tarasec.server_info.v1", "name": "box"}))
        code = ms.offer_pairing()
        status, reply, key = self.app_pair(code)
        self.assertEqual(status, 200)
        self.assertEqual(reply["proof"], ms.proof(key, "server", "ab" * 16, ms.certificate_pin(), reply["token"], "box"))
        self.assertEqual(self.call("GET", "/notifications", token=reply["token"])[0] in (200, 503), True)
        self.assertEqual(self.app_pair(code)[0], 403)                       # once only
        self.assertEqual(self.call("POST", "/pair", "code=" + code)[0], 403)

    def test_app_pairing_through_another_certificate_is_refused(self):
        code = ms.offer_pairing()
        self.assertEqual(self.app_pair(code, pin="sha256/" + "A" * 43 + "=")[0], 403)
        self.assertEqual(self.call("POST", "/pair-app", "nonce=x&proof=y")[0], 403)
        self.assertEqual(self.app_pair(code)[0], 200)                       # a refused attempt does not use it up

    def test_proof_matches_the_app(self):
        # The same values are in TaraSec_App SpecialServerRulesTest.kt.
        self.assertEqual(ms.proof(ms.sha("ABCDEFGH234567AB"), "app", "00" * 16, "sha256/" + "A" * 43 + "="),
                         "653847145c646522b49f3ddcffad7ce4f5b72bd7d4de49dc8c2863871834bbf6")

    def test_guessing_is_stopped(self):
        good = ms.offer_pairing()
        for _ in range(ms.MAX_BAD_CODES):
            self.assertEqual(self.call("POST", "/pair", "code=WRONG")[0], 403)
        self.assertEqual(self.call("POST", "/pair", "code=" + good)[0], 429)

    def test_page_escapes_the_code(self):
        self.assertNotIn("<script>", self.call("GET", "/pair?code=%22%3E%3Cscript%3E")[1])

    def test_revoked_phone(self):
        token = self.pair()["token"]
        ms.write_json(ms.STATE / "revoked.json", [ms.sha(token)])
        self.assertEqual(self.call("GET", "/server-status", token=token)[0], 401)

    def test_new_phone_gets_a_summary_and_stopped_checks_are_an_error(self):
        token = self.pair()["token"]
        first = json.loads(self.call("GET", "/notifications?after=0", token=token)[1])
        self.assertEqual(first, {"items": [], "latest": 0})
        with mock.patch.object(ms, "run_role", return_value={"name": "r", "title": "R", "state": "ok", "checks": []}):
            ms.collect()
            ms.collect()
        feed = json.loads(self.call("GET", "/notifications?after=0", token=token)[1])
        self.assertEqual([i["title"] for i in feed["items"]], ["box: a phone was connected"])
        self.put_status(time.time() - 3600)
        self.assertEqual(self.call("GET", "/notifications?after=0", token=token)[0], 200)
        self.assertEqual(self.call("GET", f"/notifications?after={feed['latest']}", token=token)[0], 503)
        self.assertTrue(json.loads(self.call("GET", "/server-status", token=token)[1])["stale"])

    def phone_check(self, now=None):
        return ms.phone_role(now or time.time())["checks"][0]

    def test_phone_alerts_are_red_until_a_phone_fetches_them(self):
        self.assertEqual((self.phone_check()["state"], self.phone_check()["detail"]), ("fail", "no phone is connected"))
        token = self.pair()["token"]
        self.call("GET", "/server-status", token=token)             # opening the server in the app is not enough
        self.assertEqual(self.phone_check()["detail"], "no connected phone has fetched alerts")
        self.assertEqual(self.call("GET", "/notifications?after=0", token=token)[0], 200)
        for _ in range(50):                                         # noted just after the answer is sent
            if self.phone_check()["state"] == "ok":
                break
            time.sleep(0.05)
        now = time.time()
        self.assertEqual([self.phone_check(now + m * 60)["state"] for m in (0, 20, 40, 70)], ["ok", "ok", "warn", "fail"])
        ms.write_json(ms.STATE / "revoked.json", [ms.sha(token)])
        self.assertEqual(self.phone_check()["detail"], "no phone is connected")

    def test_times_the_web_service_could_not_have_seen_are_ignored(self):
        for bad in (time.time() + 9999, int(time.time()) + 9999, "1", True, -5, None):
            ms.write_json(ms.WEB / "devices.json", {"a" * 64: {"alerts_at": bad}})
            self.assertEqual(self.phone_check()["state"], "fail", bad)

    def test_phone_check_is_a_dot_but_never_an_alert(self):
        sent = []
        value = {**self.config(), "report_to": "http://db/x"}
        (ms.ETC / "config.json").write_text(json.dumps(value))
        with mock.patch.object(ms, "report_to_db", lambda url, status, now: sent.append(ms.db_heartbeat(status))), \
                mock.patch.object(ms, "run_role", return_value={"name": "r", "title": "R", "state": "ok", "checks": []}):
            for _ in range(4):
                status = ms.collect()
        self.assertEqual(status["state"], "fail")
        self.assertIn(("Phone alerts", "fail"), [(c["title"], c["state"]) for c in sent[-1]["checks"]])
        self.assertEqual(ms.feed(0)["items"], [])

    def test_test_alert_and_messages_reach_the_feed_once(self):
        self.assertEqual(self.call("POST", "/test-alert", "x=1")[0], 401)
        token = self.pair()["token"]
        self.assertEqual(self.call("POST", "/test-alert", "x=1", token)[0], 200)
        self.assertEqual(self.call("POST", "/test-alert", "x=1", token)[0], 429)
        ms.notify("action", "Do this\x00", "line 1\nline 2")
        with mock.patch.object(ms, "run_role", return_value={"name": "r", "title": "R", "state": "ok", "checks": []}):
            ms.collect()
            ms.collect()
        items = json.loads(self.call("GET", "/notifications?after=0", token=token)[1])["items"]
        titles = [i["title"] for i in items]
        self.assertEqual((titles.count("Do this"), titles.count("box: test alert")), (1, 1))
        self.assertEqual(items[0]["text"], "line 1\nline 2")
        self.assertEqual(len({i["id"] for i in items}), len(items))
        for bad in (("loud", "t"), ("info", " ")):
            with self.assertRaises(ms.ConfigError):
                ms.notify(*bad, "x")

    def test_silent_clients_do_not_block(self):
        import socket
        idle = [socket.create_connection(self.server.server_address) for _ in range(5)]
        self.assertEqual(self.call("GET", "/pair")[0], 200)
        for s in idle:
            s.close()


if __name__ == "__main__":
    unittest.main()
