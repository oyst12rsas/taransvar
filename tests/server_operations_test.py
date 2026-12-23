"""Cases, suggested repairs and phone approvals of special servers. No root or systemd; real openssl and HTTPS."""
import base64
import json
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import managed_server_test as base
import server_operations as ops
ms = base.ms

NOW = 1_800_000_000
DISPATCHER = {"ai-dispatcher.dispatcher_unit": "dispatcher.service"}
STATUS = [("ai-dispatcher", "AI", "service", "ok"), ("ai-dispatcher", "AI", "answers", "ok"), ("system", "Server", "reboot", "ok")]


class Phone:
    def __init__(self, directory, name):
        self.file = directory / f"{name}.pem"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.file], check=True)
        der = subprocess.run(["openssl", "ec", "-in", self.file, "-pubout", "-outform", "DER"], check=True,
                             capture_output=True).stdout
        self.key = base64.b64encode(der).decode()

    def sign(self, pin, ask, choice, argv=None):
        text = ms.decision_text(pin, ask["id"], ops.argv_hash(argv or ask["argv"]), choice)
        raw = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.file], input=text.encode(), check=True,
                             capture_output=True).stdout
        return base64.b64encode(raw).decode()


class Operations(base.Base):
    def setUp(self):
        super().setUp()
        ops_dir = self.dir / "OPS"
        ops_dir.mkdir()
        for target, value in (("OPS", ops_dir), ("failed_units", lambda: self.failed), ("installed", lambda unit: unit != "absent.service")):
            patcher = mock.patch.object(ops, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.patch("certificate_pin", lambda: "sha256/pin")
        self.failed, self.states, self.ran, self.told, self.exit = [], {}, [], [], 0
        self.now = NOW
        self.phone, self.device = Phone(self.dir, "one"), "a" * 64
        self.settings = self.config(["ai-dispatcher"], **DISPATCHER)
        self.settings["operations"] = "approve"
        ms.write_json(ms.STATE / "approvers.json", {self.device: {"key": self.phone.key}}, group=False)

    def execute(self, argv, timeout):
        self.ran.append(argv)
        return {"exit_code": self.exit, "output": "secret output"}

    def tick(self, seconds=60, fresh=True):
        self.now += seconds
        roles = {}
        for role, title, check, state in STATUS:
            roles.setdefault(role, {"name": role, "title": title, "checks": []})["checks"].append(
                {"id": check, "title": check, "state": self.states.get(check, state), "detail": "d"})
        ms.write_json(ms.STATE / "status.json", {"name": "box", "generated": self.now - (0 if fresh else 7200),
                                                 "roles": list(roles.values())}, group=False)
        return ops.tick(self.settings, self.now, lambda *a: self.told.append(a[0]), self.execute)

    def ask(self):
        self.tick(); self.tick(); self.tick()
        return next(iter(self.tick()["asks"].values()))

    def decide(self, ask, choice="run", phone=None, device=None, **kw):
        ms.write_json(ms.WEB / "decisions.json", {ask["id"]: {
            "device": device or self.device, "choice": choice,
            "signature": (phone or self.phone).sign("sha256/pin", ask, choice, **kw)}}, group=False)

    def test_failed_service_becomes_a_case_is_approved_run_once_and_solved(self):
        self.failed = ["mail.service"]
        self.assertFalse(self.tick()["asks"], "a short problem is not asked about")
        ask = self.ask()
        self.assertEqual(ask["argv"], ["/usr/bin/systemctl", "restart", "mail.service"])
        self.assertEqual(len(self.told), 1)
        self.assertEqual(self.ran, [])
        self.decide(ask)
        self.tick()
        self.tick()
        self.assertEqual(self.ran, [ask["argv"]])
        self.failed = []
        case = self.tick()["cases"]["service:mail.service"]
        self.assertEqual((case["status"], case["attempts"][-1]["outcome"]), ("solved", "done"))
        self.assertNotIn("secret output", (ms.STATE / "operations.json").read_text())

    def test_only_an_allowed_phone_and_the_shown_command_count(self):
        self.failed = ["mail.service"]
        ask = self.ask()
        stranger = Phone(self.dir, "two")
        self.decide(ask, phone=stranger); self.tick()
        self.decide(ask, phone=stranger, device="b" * 64); self.tick()
        self.decide(ask, argv=["/usr/bin/true"]); self.tick()
        self.decide(ask)
        saved = json.loads((ms.WEB / "decisions.json").read_text())
        saved[ask["id"]]["choice"] = "never"                        # signed "run", changed on the way
        ms.write_json(ms.WEB / "decisions.json", saved, group=False); self.tick()
        for junk in ("[]", "{", json.dumps({ask["id"]: 1}), json.dumps({ask["id"]: {"choice": "run", "device": [], "signature": 3}}),
                     json.dumps({ask["id"]: {"choice": "run", "device": self.device, "signature": None}})):
            (ms.WEB / "decisions.json").write_text(junk); self.tick()
        self.decide(ask)
        ms.write_json(ms.STATE / "revoked.json", [self.device], group=False); self.tick()
        self.assertEqual(self.ran, [])
        ms.write_json(ms.STATE / "revoked.json", [], group=False); self.tick()
        self.assertEqual(self.ran, [ask["argv"]])

    def test_inspect_mode_shows_the_suggestion_but_never_asks_or_runs(self):
        self.failed = ["mail.service"]
        ask = self.ask()
        self.settings["operations"] = "inspect"
        self.decide(ask)
        state = self.tick()
        self.assertEqual((state["asks"], self.ran), ({}, []))
        self.assertEqual(state["cases"]["service:mail.service"]["suggestions"], ["Restart mail.service"])

    def test_approval_after_the_problem_went_away_does_nothing(self):
        self.failed = ["mail.service"]
        ask = self.ask()
        self.failed = []
        self.decide(ask)
        self.assertEqual(self.tick()["asks"], {})
        self.assertEqual(self.ran, [])

    def test_missing_evidence_neither_solves_nor_repairs(self):
        self.failed, self.states = ["mail.service"], {"service": "fail", "answers": "fail"}
        self.ask()
        self.failed, self.states = None, {"service": "unknown", "answers": "unknown"}
        for fresh in (True, False):
            self.assertEqual({c["status"] for c in self.tick(fresh=fresh)["cases"].values()}, {"open"})
        self.failed, self.states = [], {}
        self.assertEqual({c["status"] for c in self.tick()["cases"].values()}, {"solved"})

    def test_role_service_and_failed_service_are_one_case_and_other_checks_need_a_person(self):
        self.failed, self.states = ["dispatcher.service"], {"service": "fail", "answers": "fail"}
        cases = self.tick()["cases"]
        self.assertEqual(set(cases), {"service:dispatcher.service", "check:ai-dispatcher.answers"})
        self.assertTrue(cases["check:ai-dispatcher.answers"]["needs_person"])

    def test_a_service_that_is_not_installed_needs_a_person(self):
        self.failed = ["absent.service"]
        self.tick(); self.tick(); state = self.tick()
        self.assertEqual(state["asks"], {})
        self.assertTrue(state["cases"]["service:absent.service"]["needs_person"])

    def test_no_and_never(self):
        self.failed = ["mail.service"]
        self.decide(self.ask(), "no")
        self.assertEqual(self.tick()["asks"], {})
        self.assertEqual(self.tick(3600)["asks"], {})
        ask = next(iter(self.tick(86400)["asks"].values()))
        self.decide(ask, "never")
        self.tick()
        self.failed = []; self.tick()
        self.failed = ["mail.service"]; self.tick()
        state = self.tick(2 * 86400)
        self.assertEqual((state["asks"], self.ran), ({}, []))
        self.assertTrue(state["cases"]["service:mail.service"]["needs_person"])

    def test_gives_up_after_three_attempts(self):
        self.failed, self.exit = ["mail.service"], 1
        for _ in range(3):
            self.decide(self.ask())
            self.tick()
            self.tick(300)
        state = self.tick(300)
        self.assertEqual((len(self.ran), state["asks"]), (3, {}))
        self.assertTrue(state["cases"]["service:mail.service"]["needs_person"])

    def test_interrupted_repair_is_not_repeated(self):
        self.failed = ["mail.service"]
        ask = self.ask()
        self.decide(ask)
        with mock.patch.object(self, "execute", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.tick()
        state = self.tick()
        self.assertEqual(state["cases"]["service:mail.service"]["attempts"][-1]["outcome"], "interrupted")
        self.assertEqual((self.ran, state["asks"]), ([], {}))

    def test_restart_of_the_server(self):
        self.states = {"reboot": "warn"}
        ask = self.ask()
        self.assertEqual(ask["argv"], ["/usr/bin/systemctl", "reboot"])
        self.decide(ask)
        with mock.patch.object(self, "execute", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.states = {}
        with mock.patch.object(ops, "boot_id", lambda: "next"):
            case = self.tick()["cases"]["check:system.reboot"]
        self.assertEqual((case["status"], case["attempts"][-1]["outcome"]), ("solved", "done"))

    def test_auto_mode_repairs_by_itself_once_per_round_and_tells_the_owner(self):
        self.settings["operations"] = "auto"
        self.failed = ["mail.service"]
        self.tick()
        self.assertEqual(self.ran, [], "a short problem is left alone")
        self.tick(); self.tick(); state = self.tick()
        restart = ["/usr/bin/systemctl", "restart", "mail.service"]
        self.assertEqual((self.ran, state["asks"]), ([restart], {}))
        self.assertEqual(self.told, ["Repaired: Restart mail.service"])
        self.tick()
        self.assertEqual(len(self.ran), 1, "waits for a fresh check before trying again")
        self.failed = []
        case = self.tick()["cases"]["service:mail.service"]
        self.assertEqual((case["status"], case["attempts"][-1]["outcome"]), ("solved", "done"))

    def test_auto_mode_gives_up_after_three_attempts(self):
        self.settings["operations"] = "auto"
        self.failed, self.exit = ["mail.service"], 1
        for _ in range(12):
            state = self.tick(120)
        self.assertEqual(len(self.ran), 3)
        self.assertTrue(state["cases"]["service:mail.service"]["needs_person"])
        self.assertEqual(self.told.count("Restart mail.service did not work"), 3)

    def test_auto_mode_still_asks_before_restarting_the_server(self):
        self.settings["operations"] = "auto"
        self.states = {"reboot": "warn"}
        ask = self.ask()
        self.assertEqual((ask["argv"], self.ran), (["/usr/bin/systemctl", "reboot"], []))
        self.decide(ask)
        self.tick()
        self.assertEqual(self.ran, [["/usr/bin/systemctl", "reboot"]])

    def test_run_is_bounded(self):
        self.assertEqual(ops.run(["/bin/sh", "-c", "yes | head -c 1000000; exit 3"], 10)["exit_code"], 3)
        self.assertLessEqual(len(ops.run(["/bin/sh", "-c", "yes | head -c 1000000"], 10)["output"]), 65536)
        started = time.monotonic()
        self.assertEqual(ops.run(["/bin/sleep", "30"], 0.2)["exit_code"], 124)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(ops.run(["/no/such/file"], 1)["exit_code"], 127)

    def test_announcement_keeps_the_rest_of_the_alert_file(self):
        ms.write_json(ms.STATE / "alerts.json", {"last": 5, "items": [], "checks": {"a": 1}, "devices": ["x"]}, group=False)
        ops.announce("t", "x", NOW)
        saved = json.loads((ms.STATE / "alerts.json").read_text())
        self.assertEqual((saved["checks"], saved["devices"], len(saved["items"])), ({"a": 1}, ["x"], 1))


class Endpoints(base.Web):
    """The whole way: phone, web service, owner's command, root program."""

    def test_a_phone_approves_only_after_the_owner_allowed_it(self):
        ops_dir = self.dir / "OPS"; ops_dir.mkdir()
        patcher = mock.patch.object(ops, "OPS", ops_dir); patcher.start(); self.addCleanup(patcher.stop)
        token, phone = self.pair()["token"], Phone(self.dir, "one")
        self.assertEqual(self.call("GET", "/operations")[0], 401)
        self.assertEqual(json.loads(self.call("GET", "/operations", token=token)[1])["mode"], "off")
        config = ms.load_config(); config["operations"] = "approve"
        ms.write_json(ms.ETC / "config.json", config, group=False)
        ran = []
        def tick(now):
            self.put_status(now)
            with mock.patch.object(ops, "failed_units", lambda: ["mail.service"]), \
                    mock.patch.object(ops, "installed", lambda unit: True):
                ops.tick(config, now, lambda *a: None, lambda argv, t: ran.append(argv) or {"exit_code": 0})
        tick(time.time() - 300); tick(time.time() - 100)
        shown = json.loads(self.call("GET", "/operations", token=token)[1])
        ask = shown["asks"][0]
        self.assertIsNone(shown["allowed_key"])

        self.assertEqual(self.call("POST", "/operations/key", urlencode({"key": "AAAA"}), token)[0], 400)
        self.assertEqual(self.call("POST", "/operations/key", urlencode({"key": phone.key}))[0], 401)
        self.assertEqual(self.call("POST", "/operations/key", urlencode({"key": phone.key}), token)[0], 200)
        body = urlencode({"ask": ask["id"], "choice": "run", "signature": phone.sign(ms.certificate_pin(), ask, "run")})
        self.assertEqual(self.call("POST", "/operations/decision", body)[0], 401)
        self.assertEqual(self.call("POST", "/operations/decision", body.replace("run", "maybe"), token)[0], 409)
        self.assertEqual(self.call("POST", "/operations/decision", body, token)[0], 200)
        tick(time.time())
        self.assertEqual(ran, [])
        with self.assertRaises(ms.ConfigError):
            ms.command_allow(mock.Mock(code="AAAA-AAAA-AAAA-AAAA"))
        ms.command_allow(mock.Mock(code=ms.key_code(phone.key).lower()))
        self.assertEqual(json.loads(self.call("GET", "/operations", token=token)[1])["allowed_key"], ms.key_code(phone.key))
        tick(time.time())
        self.assertEqual(ran, [ask["argv"]])
        self.assertEqual(self.call("POST", "/operations/decision", body, token)[0], 409)


class SharedVectors(unittest.TestCase):
    """The same values are in TaraSec_App ManagedServerOperationsTest.kt."""

    def test_values(self):
        key = base64.b64encode(ms.P256 + bytes(range(64))).decode()
        self.assertTrue(ms.valid_key(key))
        self.assertEqual(ms.key_code(key), "AEY5-3KLF-J7XY-NVLY")
        self.assertEqual(ops.argv_hash(["/usr/bin/systemctl", "restart", "æ.service"]), "a81bd71229f6f6dc7bda3772cc4ad20d8ead6040d2c49d52ca4d5a91356875fa")


# The imported base classes would otherwise run again here.
def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite(loader.loadTestsFromTestCase(c) for c in (Operations, SharedVectors))
    suite.addTest(Endpoints("test_a_phone_approves_only_after_the_owner_allowed_it"))
    return suite


if __name__ == "__main__":
    unittest.main()
