import json
import unittest
from pathlib import Path
from unittest.mock import patch

import managed_server as server


class VmHostTest(unittest.TestCase):
    def setUp(self):
        self.role = json.loads((Path(__file__).parent / "roles/vm-host.json").read_text())
        server.check_role(self.role, "vm-host")

    def inventory(self, rows):
        with patch.object(server.subprocess, "run") as run:
            run.return_value.stdout = (" Id   Name    State\n---------------------\n" + rows).encode()
            result = server.run_role(self.role, {})["checks"][0]
            self.assertIn("--readonly", run.call_args.args[0])
            return result

    def test_inventory(self):
        result = self.inventory(" 1   wt-gw1  running\n -   old node   shut off\n")
        self.assertEqual(result["state"], "ok")
        self.assertEqual(result["guests"][1], {"name": "old node", "state": "shut off"})
        self.assertTrue(result["always"])
        self.assertEqual(self.inventory("")["guests"], [])

    def test_problems(self):
        self.assertEqual(self.inventory(" 1  test  paused")["state"], "warn")
        self.assertEqual(self.inventory(" -  test  crashed")["state"], "fail")
        self.assertEqual(self.inventory("bad data")["state"], "unknown")
        with patch.object(server.subprocess, "run", side_effect=OSError):
            check = server.run_role(self.role, {})["checks"][0]
            self.assertEqual(check["state"], "unknown")
            self.assertNotIn("guests", check)

    def test_limit(self):
        check = self.inventory(" -  old  shut off\n" * 201 + " 2  problem  paused")
        self.assertEqual(len(check["guests"]), 200)
        self.assertEqual(check["guests"][0]["name"], "problem")
        self.assertIn("200 of 202", check["detail"])
