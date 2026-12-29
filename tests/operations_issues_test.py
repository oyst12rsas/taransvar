import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'misc'))
import json
import tempfile
from unittest.mock import patch
import operations_issue_catalog as issue_catalog
from operations_issues import account_service_findings, observe, progress, report, shadowed_loopback_findings, firmware_update_findings
from types import SimpleNamespace
from operations_schedule import choose_trigger

class IssueTests(unittest.TestCase):
    def test_central_outage_record_is_named_and_closes_when_it_ends(self):
        with tempfile.TemporaryDirectory() as folder:
            record = Path(folder) / 'outage.json'
            check = lambda now: account_service_findings(now, record)
            self.assertEqual(check(1000), {})
            record.write_text('{"since": 100, "checked_at": 1000}')
            record.chmod(0o644)
            owner = SimpleNamespace(st_mode=0o100644, st_uid=0, st_size=40)
            with patch.object(Path, 'lstat', return_value=owner):
                state = {}
                observe(state, 'account_service', check(1010), 1010)
                self.assertIsNone(check(5000))  # The poller stopped: no evidence either way.
                record.write_text('[]')
                self.assertIsNone(check(1010))
            catalog = issue_catalog.load(Path(folder) / 'none')
            issue_catalog.annotate(state, catalog, [])
            item = state['issues']['account_service:unavailable']
            self.assertEqual((item['action'], item['severity']), ('ignore', 'warning'))
            self.assertIsNone(choose_trigger(state, {}, {}, [], 5000))
            record.unlink()
            observe(state, 'account_service', check(1070), 1070)
            self.assertEqual(item['status'], 'solved')

    def test_loopback_address_inside_attached_network_is_reported(self):
        rows = [{'ifname': 'lo', 'addr_info': [
                    {'family': 'inet', 'local': '127.0.0.1', 'prefixlen': 8},
                    {'family': 'inet', 'local': '100.68.10.7', 'prefixlen': 32},
                    {'family': 'inet', 'local': '198.51.100.4', 'prefixlen': 32},
                    {'family': 'inet6', 'local': '::1', 'prefixlen': 128},
                    {'family': 'inet6', 'local': 'fd00:1::7', 'prefixlen': 128}]},
                {'ifname': 'wt0', 'addr_info': [
                    {'family': 'inet', 'local': '100.68.126.0', 'prefixlen': 16},
                    {'family': 'inet6', 'local': 'fd00:1::2', 'prefixlen': 64},
                    {'family': 'inet6', 'local': 'fe80::1', 'prefixlen': 64}]}]
        run = lambda argv, timeout: {'exit_code': 0, 'output': json.dumps(rows)}
        findings = shadowed_loopback_findings(run)
        self.assertEqual(sorted(findings), ['100.68.10.7', 'fd00:1::7'])
        self.assertIn('100.68.0.0/16 on wt0', findings['100.68.10.7'])

    def test_loopback_check_without_evidence_reports_nothing(self):
        self.assertIsNone(shadowed_loopback_findings(lambda argv, timeout: {'exit_code': 1, 'output': ''}))
        self.assertIsNone(shadowed_loopback_findings(lambda argv, timeout: {'exit_code': 0, 'output': 'not json'}))
        clean = [{'ifname': 'lo', 'addr_info': [{'family': 'inet', 'local': '127.0.0.1', 'prefixlen': 8}]}]
        self.assertEqual(shadowed_loopback_findings(lambda argv, timeout: {'exit_code': 0, 'output': json.dumps(clean)}), {})

    def test_deduplicate_reopen_and_verified_close(self):
        state = {}
        observe(state, 'service', {'a.service': 'Failed'}, 10)
        observe(state, 'service', {'a.service': 'Failed'}, 20)
        item = state['issues']['service:a.service']
        self.assertEqual(len(item['history']), 1)
        self.assertEqual(item['discovered_at'], 10)
        state.update(status='command_executed', last_action_result={'exit_code': 0})
        progress(state, 21)
        self.assertEqual(item['status'], 'verification_pending')
        observe(state, 'service', {}, 30)
        self.assertEqual(item['status'], 'solved')
        observe(state, 'service', {'a.service': 'Failed'}, 40)
        self.assertEqual(item['status'], 'open')
        self.assertEqual(item['history'][-1]['kind'], 'reopened')

    def test_failed_command_remains_pending_and_retries(self):
        state = {}
        observe(state, 'service', {'a.service': 'Failed'}, 10)
        state.update(status='command_failed', last_model_attempt_at=20, last_action_result={'exit_code': 1})
        progress(state, 20)
        item = state['issues']['service:a.service']
        self.assertEqual(item['status'], 'blocked')
        state['last_model_attempt_at'] = 20
        evidence = {'triggered': False}
        self.assertIsNone(choose_trigger(state, {}, evidence, [], 919))
        self.assertEqual(choose_trigger(state, {}, evidence, [], 920), 'pending_issue')
        progress(state, 921)
        self.assertEqual(item['next_action_at'], 920) # repeated saves do not postpone work

    def test_outage_history_replays_oldest_until_receipt_and_argv_stays_local(self):
        state = {}
        observe(state, 'service', {'a': 'Failed'}, 1)
        for i in range(40):
            state.update(status='command_failed', last_action_result={'exit_code': i},
                         issue_decision={'argv': ['/bin/tool', 'SECRET']})
            progress(state, i+2)
        item = state['issues']['service:a']
        self.assertEqual(len(item['history']), 41)
        first = report(state, {})[0]
        self.assertEqual(first['history'][0]['event_id'], 1)
        second = report(state, {item['incarnation']: 16})[0]
        self.assertEqual(second['history'][0]['event_id'], 17)
        self.assertNotIn('SECRET', str(first))
        self.assertEqual(report(state, {item['incarnation']: 41})[0]['history'], [])

    def test_report_without_receipts_stays_within_status_column(self):
        # A DB server reports only to itself and never gets a receipt, so every
        # issue keeps its unacknowledged history; the minute report must still
        # fit the 64 KiB TEXT column it is stored in.
        state = {}
        names = {'svc%02d' % i: 'Failed ' + 'x' * 400 for i in range(40)}
        observe(state, 'service', names, 1)
        for i in range(30):
            state.update(status='needs_escalation', last_action_result={'exit_code': i},
                         task_state={'next_check': 'Continue repair or verify ' + 'y' * 200})
            progress(state, i + 2)
        observe(state, 'service', {k: v for k, v in list(names.items())[:3]}, 40)
        issues = report(state, {})
        self.assertLess(len(json.dumps(issues)), 56000)
        # Open cases come before solved ones when something must be left out.
        self.assertEqual({i['key'] for i in issues if i['status'] not in ('solved', 'settled')},
                         {'service:svc00', 'service:svc01', 'service:svc02'})
        # History is a prefix from the receipt, so later receipts cannot skip events.
        for item in issues:
            ids = [e['event_id'] for e in item['history']]
            self.assertEqual(ids, list(range(1, len(ids) + 1)))

    def test_other_check_cannot_close_issue(self):
        state = {}
        observe(state, 'deployment', {'missing': 'Missing'}, 1)
        observe(state, 'service', {}, 2)
        self.assertEqual(state['issues']['deployment:missing']['status'], 'open')

    def test_incomplete_inventory_never_closes_and_model_text_cannot_solve(self):
        state = {}
        observe(state, 'deployment', {'missing': 'Missing'}, 1)
        observe(state, 'deployment', {'inventory_unknown': 'Unknown'}, 2, complete=False)
        self.assertEqual(state['issues']['deployment:missing']['status'], 'open')
        state.update(status='reported', task_state={'verified':['Everything fixed'], 'next_check':'SECRET'})
        progress(state, 3)
        self.assertNotEqual(state['issues']['deployment:missing']['status'], 'solved')
        self.assertNotIn('SECRET', str(report(state, {})))

    def test_command_is_not_assigned_to_unrelated_issue(self):
        state = {}
        observe(state, 'service', {'a':'Failed', 'b':'Failed'}, 1)
        state.update(status='command_executed', active_issue_key='service:a', issue_decision={'argv':['/bin/repair']})
        progress(state, 2)
        self.assertEqual(state['issues']['service:a']['commands'], ['/bin/repair'])
        self.assertEqual(state['issues']['service:b']['commands'], [])
        self.assertNotEqual(state['issues']['service:b']['status'], 'verification_pending')

    def test_string_receipt_is_accepted_and_description_explains_verification(self):
        state = {}
        observe(state, 'service', {'a.service':'Failed'}, 1)
        item = state['issues']['service:a.service']
        view = report(state, {item['incarnation']:'1'})[0]
        self.assertEqual(view['history'], [])
        self.assertIn('a.service', view['verification_needed'])
        self.assertIn('queued for automatic', view['status_explanation'])

    def test_read_only_command_is_not_a_successful_repair(self):
        state = {}
        observe(state, 'service', {'a':'Failed'}, 1)
        state.update(status='command_executed', last_action_result={'read_only':True,'exit_code':0})
        progress(state, 2)
        self.assertEqual(state['issues']['service:a']['status'], 'pending')


class FirmwareTests(unittest.TestCase):
    """Firmware updates are N/A in a virtual machine: its firmware is the host's."""
    def fake(self, vm, upgrades):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv[0])
            if argv[0] == 'systemd-detect-virt':
                return SimpleNamespace(returncode=0 if vm else 1, stdout='')
            return SimpleNamespace(returncode=0, stdout=json.dumps(
                {'Devices': [{'Name': 'disk', 'Releases': [{}]}] * upgrades}))
        return run, calls

    def test_physical_server_reports_available_firmware(self):
        run, calls = self.fake(vm=False, upgrades=2)
        self.assertEqual(firmware_update_findings(run), {'available': '2 device firmware upgrade(s) are available'})
        self.assertIn('fwupdmgr', calls)

    def test_virtual_machine_has_no_firmware_issue_and_skips_fwupd(self):
        run, calls = self.fake(vm=True, upgrades=2)
        self.assertEqual(firmware_update_findings(run), {})
        self.assertNotIn('fwupdmgr', calls)

    def test_missing_detect_virt_falls_back_to_fwupd(self):
        def run(argv, **kwargs):
            if argv[0] == 'systemd-detect-virt':
                raise FileNotFoundError(argv[0])
            return SimpleNamespace(returncode=0, stdout='{"Devices": []}')
        self.assertEqual(firmware_update_findings(run), {})
