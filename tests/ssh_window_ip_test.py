import ipaddress
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "misc"))
import ssh_google_window as w


class WindowIP(unittest.TestCase):
    def test_lifetime(self):
        local = [ipaddress.ip_network("88.90.184.124/32")]
        state = {}
        with patch.multiple(w, configuration=lambda: (5822, local), settings=lambda path: {"SSH_ALLOW_APPROVER_IP":"yes"},
                            migration_blocked=lambda port: False, decoy_enabled=lambda: False,
                            read_state=lambda: state.copy(), write_state=lambda data: (state.clear(), state.update(data)),
                            command=Mock(), apply_rules=Mock()), \
                patch.object(w.local_manager_policy, "require_manager"), patch.object(w.time, "time", return_value=100):
            job = "a"*32
            w.open_window(job, 400, "b"*64, 100, "83.108.76.79")
            w.reconcile()
            w.apply_rules.assert_called_with(5822, local+[ipaddress.ip_network("83.108.76.79/32")], 400)
            with self.assertRaises(ValueError):
                w.open_window(job, 400, "b"*64, 100, "8.8.8.8")
            w.close_window(job)
            self.assertNotIn("window_ip", state)
            w.reconcile()
            w.apply_rules.assert_called_with(5822, local, 0)

    def test_address(self):
        local = [ipaddress.ip_network("10.0.0.0/8")]
        with patch.object(w, "settings", return_value={}):
            self.assertEqual(w.window_sources(local, "8.8.8.8"), local)
        with patch.object(w, "settings", return_value={"SSH_ALLOW_APPROVER_IP":"yes"}):
            self.check_addresses(local)

    def check_addresses(self, local):
        for invalid in ("127.0.0.1", "10.1.1.1", "0.0.0.0/0", "8.8.8.8/24", "::1", "224.0.0.1", 1):
            with self.assertRaises(ValueError):
                w.window_sources(local, invalid)
        with patch.object(w, "settings", return_value={"SSH_ALLOW_APPROVER_IP":"yes"}):
            self.assertEqual(w.window_sources(local, "2606:4700:4700::1111")[-1].prefixlen, 128)
        with patch.object(w, "settings", return_value={"SSH_ALLOW_APPROVER_IP":"no"}):
            self.assertEqual(w.window_sources(local, "8.8.8.8"), local)


if __name__ == "__main__":
    unittest.main()
