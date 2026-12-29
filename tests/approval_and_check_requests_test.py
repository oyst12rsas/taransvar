"""Offline regression tests for kernel check requests and heartbeat scheduling."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import runpy
import time

ROOT = Path(__file__).resolve().parents[1]


class RecoveryTests(unittest.TestCase):
    def test_independent_minute_retry(self):
        timer = ROOT / "misc/systemd/tarasec-agent-approvals.timer"
        lines = timer.read_text().splitlines()
        self.assertIn("OnCalendar=minutely", lines)
        self.assertIn("Persistent=true", lines)
        self.assertFalse(any(line.startswith("OnUnit") for line in lines))

    def test_watchdog(self):
        worker = Mock(STATUS_PATH="/missing/status")
        with patch.dict("sys.modules", agent_approval_worker=worker, ssh_google_window=Mock()):
            recover = runpy.run_path(str(ROOT / "misc/ssh_approval_poll.py"))["recover_elapsed_timer"]
        with patch("subprocess.run") as run, patch("os.stat") as stat:
            stat.return_value.st_mtime = time.time()
            recover()
            run.assert_not_called()
            stat.side_effect = FileNotFoundError
            for state, enabled in [("waiting", "enabled"), ("dead", "enabled"),
                                   ("elapsed", "disabled"), ("elapsed", "enabled")]:
                run.reset_mock()
                run.return_value.stdout = f"SubState={state}\nUnitFileState={enabled}\n"
                recover()
                if state == "elapsed" and enabled == "enabled":
                    self.assertEqual(run.call_args.args[0], [
                        "systemctl", "--no-block", "try-restart", "tarasec-agent-approvals.timer"])
                else:
                    self.assertEqual(run.call_count, 1)
            run.side_effect = subprocess.TimeoutExpired("systemctl", 2)
            recover()

    def test_check_request_ownership(self):
        code = (ROOT / "tarakernel/module_timed_operations.c").read_text()
        start = code.index("void sendCheckRequests(int nProcessId)\n{")
        function = code[start:code.index("\n}", start) + 2]
        harness = r"""
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#define C_CHECK_ARRAY_SIZE 4
#define N_SENDBUF_SIZE 2000
#define GFP_KERNEL 0
#define e_PossiblePartner 1
#define swappedEndian(x) (x)
#define pr_info(...) ((void)0)
struct setup { struct { unsigned ip; int eCheckType; } cCheckThese[4]; };
static struct setup data, *pSetup = &data;
static int attempts, live, sent, fail, drained;
static void *kmalloc(size_t size, int flags) {
    attempts++;
    if (fail) return NULL;
    if (drained) data.cCheckThese[0].ip = 0;
    live++;
    return malloc(size);
}
static void kfree(void *p) { live--; free(p); }
static void sendMessage(int pid, char *buf) {
    assert(pid == 42 && !strcmp(buf, "CHECK|partner?:123^"));
    sent++;
}
""" + function + r"""
int main(void) {
    for (int i = 0; i < 10000; i++) sendCheckRequests(42);
    assert(!attempts && !live && !sent);
    data.cCheckThese[0].ip = 123;
    data.cCheckThese[0].eCheckType = 1;
    fail = 1;
    sendCheckRequests(42);
    assert(data.cCheckThese[0].ip == 123 && !live && !sent);
    fail = 0;
    sendCheckRequests(42);
    assert(!data.cCheckThese[0].ip && !live && sent == 1);
    data.cCheckThese[0].ip = 123;
    drained = 1;
    sendCheckRequests(42);
    assert(!live && sent == 1);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "check"
            subprocess.run(["cc", "-std=gnu11", "-x", "c", "-", "-o", exe],
                           input=harness, text=True, check=True)
            subprocess.run([exe], check=True)


if __name__ == "__main__":
    unittest.main()
