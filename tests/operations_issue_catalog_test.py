import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'misc'))
import json
import re
import tempfile
import unittest
from unittest.mock import Mock, patch

import operations_issue_catalog as catalog_module
import operations_service_start as service_start
from operations_issues import stopped_services
from operations_issue_catalog import load, resolve, annotate, run_local_handler, node_roles, markdown
from operations_issues import observe, event, progress
from operations_schedule import choose_issue, choose_trigger
import operations_upgrade as upgrade

MISC = ROOT / 'misc'


def slug(text):
    """Same key rule the agent uses for server manager findings."""
    return re.sub(r'[^a-z0-9]+', '_', text.lower()).strip('_')[:64]


class ShippedCatalogTests(unittest.TestCase):
    def setUp(self):
        self.catalog = load(local_path=None)

    def test_ssh_decoy_question_is_yellow_private_and_remembers_no(self):
        from operations_issues import check_ssh_decoy_choice, SSH_DECOY_CHOICE, settle, report
        with tempfile.TemporaryDirectory() as tmp:
            def trusted(path):
                return Path(tmp) / path.name
            state = {}
            fw = Path(tmp) / 'tarasecfw.conf'
            policy = Path(tmp) / 'tarasec-server-manager.conf'
            policy.write_text('SSH_GOOGLE_REOPEN_ENABLED=yes\n')
            base = 'SSH_HONEYPOT="on"\nSSH_PORT="5822"\nSSH_HONEYPOT_DEMO_NODE_TOKEN=PRIVATE\n'
            for extra in ('SSH_CLOSED_HONEYPOT=no', 'SSH_CLOSED_HONEYPOT=yes',
                          'ALLOW_SSH=0', 'SSH_HONEYPOT_PORT=5822', 'SSH_HONEYPOT=off'):
                fw.write_text(base + extra)
                check_ssh_decoy_choice(state, 100, trusted)
                self.assertFalse(state.get('issues'))
            fw.write_text(base)
            check_ssh_decoy_choice(state, 101, trusted)
            annotate(state, self.catalog, [])
            check_ssh_decoy_choice(state, 102, trusted)
            item = report(state, {})[0]
            self.assertEqual((item['status'], item['severity'], item['action']),
                             ('with_owner', 'warning', 'send_to_owner'))
            self.assertNotIn('PRIVATE', json.dumps(item))
            self.assertIsNone(choose_issue(state, 200, requested=True))
            self.assertEqual(len(item['history']), 2)
            policy.unlink()
            check_ssh_decoy_choice(state, 103, trusted)
            self.assertEqual(state['issues'][SSH_DECOY_CHOICE]['status'], 'with_owner')
            policy.write_text('SSH_GOOGLE_REOPEN_ENABLED=yes\n')
            fw.write_text(base + 'SSH_CLOSED_HONEYPOT=yes')
            check_ssh_decoy_choice(state, 104, trusted)
            self.assertEqual(state['issues'][SSH_DECOY_CHOICE]['status'], 'solved')
            fw.write_text(base)
            check_ssh_decoy_choice(state, 105, trusted)
            self.assertTrue(settle(state, SSH_DECOY_CHOICE, 106))
            check_ssh_decoy_choice(state, 107, trusted)
            self.assertEqual(state['issues'][SSH_DECOY_CHOICE]['status'], 'settled')

    def test_every_observed_category_has_an_entry(self):
        categories = set()
        for path in MISC.glob('*.py'):
            categories |= set(re.findall(r"observe(?:_issues)?\(\s*state,\s*'([a-z_]+)'", path.read_text()))
        categories |= {'manual'}  # created by Gatekeeper → Report an issue
        self.assertGreaterEqual(categories, {'service', 'resource', 'deployment', 'reboot', 'upgrade',
                                             'upgrade_task', 'security', 'issue_catalog'})
        for category in categories:
            self.assertTrue(any(p.split(':', 1)[0] == category for p in self.catalog['entries']),
                            category + ' has no catalog entry')

    def test_tamper_issue_has_its_own_entry(self):
        from operations_command_flow import TAMPER_ISSUE
        for key in TAMPER_ISSUE:
            self.assertIn('security:' + key, self.catalog['entries'])

    def test_every_server_manager_finding_has_its_own_entry(self):
        source = (MISC / 'agent_approval_worker.py').read_text()
        findings = re.findall(r'concerns\.append\("([^"]+)"\)', source)
        self.assertGreaterEqual(len(findings), 10)
        for text in findings:
            self.assertIn('security_check:' + slug(text), self.catalog['entries'], text)

    def test_every_gateway_firewall_finding_has_its_own_entry_with_evidence(self):
        source = (MISC / 'operations_deployment.py').read_text()
        findings = sorted(set(re.findall(r"findings\.append\('(firewall_[a-z0-9_]+)'\)", source)))
        self.assertGreaterEqual(len(findings), 8)
        for finding in findings:
            entry = resolve(self.catalog, 'deployment:' + finding)
            self.assertEqual(entry['entry'], 'deployment:' + finding)
            # Faults with one known answer are repaired by code before the AI is asked.
            known = finding in ('firewall_ssh_rule_ignores_allowed_sources', 'firewall_ipv6_input_policy_accept',
                                'firewall_ssh_guard_conflicts_with_config')
            self.assertEqual(entry['action'], 'handle_locally' if known else 'send_inhouse_ai')
            self.assertTrue(entry['evidence'], finding)

    def test_every_withheld_release_task_has_its_own_entry(self):
        release = json.loads((ROOT / 'release.json').read_text())
        for name, state in release['managed_tasks'].items():
            if state != 'ready':
                self.assertIn('upgrade_task:' + name, self.catalog['entries'], name)

    def test_referenced_documents_exist(self):
        for pattern, entry in self.catalog['entries'].items():
            for doc in re.findall(r'docs/[A-Za-z0-9_.-]+\.md', entry['handling']):
                self.assertTrue((ROOT / doc).is_file(), pattern + ' refers to missing ' + doc)

    def test_shipped_defaults_keep_today_behaviour(self):
        # being_tested tasks are ignored; work only a person may do (by-hand tasks, firmware,
        # updates the nightly run left behind) goes to the owner; everything else to the AI.
        actions = {p: e['action'] for p, e in self.catalog['entries'].items()}
        # The optional timed SSH window (turned on by hand from the console) is ignored too.
        self.assertEqual({p for p, a in actions.items() if a == 'ignore'},
                         {'upgrade_task:operations', 'upgrade_task:ssh-window',
                          'account_service:unavailable'})  # a central outage, not this unit's
        self.assertEqual({p for p, a in actions.items() if a == 'send_to_owner'},
                         {'upgrade_task:*', 'upgrade_task:ssh-key', 'upgrade_task:ssh-auth', 'upgrade_task:tarakernel',
                          'firmware:*', 'package_update:*', 'ssh_policy:closed_honeypot'})
        self.assertEqual(self.catalog['entries']['package_update:*']['handled_by'], 'nightly_upgrade')
        self.assertEqual(self.catalog['unknown_action'], 'send_inhouse_ai')

    def test_generated_document_is_current(self):
        self.assertEqual((ROOT / 'docs/ISSUES.md').read_text(), markdown(self.catalog) + '\n',
                         'Run: python3 misc/operations_issue_catalog.py --markdown > docs/ISSUES.md')

    def test_resolution_prefers_exact_key_then_category(self):
        self.assertEqual(resolve(self.catalog, 'upgrade_task:tarakernel', [])['entry'], 'upgrade_task:tarakernel')
        self.assertEqual(resolve(self.catalog, 'upgrade_task:new-thing', [])['entry'], 'upgrade_task:*')
        unknown = resolve(self.catalog, 'brand_new:finding', [])
        self.assertEqual((unknown['action'], unknown['entry']), ('send_inhouse_ai', None))

    def test_issue_missing_from_the_catalog_does_not_block_annotation(self):
        # Audi: an open issue whose key had no catalog entry raised KeyError('severity')
        # in annotate() and blocked the operations agent at the issue_catalog stage.
        state = {'issues': {'brand_new:finding': {'key': 'brand_new:finding', 'status': 'open'}}}
        annotate(state, self.catalog, [])
        item = state['issues']['brand_new:finding']
        self.assertEqual((item['action'], item['severity'], item['catalog_entry']), ('send_inhouse_ai', 'critical', None))
        self.assertEqual(resolve(self.catalog, 'brand_new:finding', [])['escalate_after'], 3)


class LocalCatalogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.local = Path(self.tmp.name) / 'local.json'

    def tearDown(self):
        self.tmp.cleanup()

    def load(self, data, **kwargs):
        self.local.write_text(json.dumps(data))
        return load(local_path=self.local, today='2026-12-05', **kwargs)

    def test_absent_local_catalog_uses_defaults(self):
        self.assertEqual(load(local_path=self.local)['meta']['local'], 'absent')

    def test_partial_override_and_new_entry(self):
        catalog = self.load({'schema': 1, 'entries': {
            'reboot:required': {'action': 'ignore', 'reason': 'Rebooted by the site scheduler'},
            'site:backup_failed': {'title': 'Backup failed', 'action': 'send_inhouse_ai', 'handling': 'Check the backup log.'}}})
        self.assertEqual(catalog['meta']['local'], 'ok')
        self.assertEqual(catalog['meta']['local_entries'], ['reboot:required', 'site:backup_failed'])
        reboot = resolve(catalog, 'reboot:required', [])
        self.assertEqual((reboot['action'], reboot['origin'], reboot['reason']), ('ignore', 'local', 'Rebooted by the site scheduler'))
        self.assertTrue(reboot['handling'])  # kept from the shipped entry
        self.assertEqual(resolve(catalog, 'site:backup_failed', [])['origin'], 'local')

    def test_override_to_ai_drops_shipped_ignore_reason(self):
        catalog = self.load({'schema': 1, 'entries': {'upgrade_task:operations': {'action': 'send_inhouse_ai'}}})
        self.assertNotIn('reason', resolve(catalog, 'upgrade_task:operations', []))

    def test_invalid_local_catalog_is_ignored_as_a_whole(self):
        for data in ({'schema': 1, 'entries': {'reboot:required': {'action': 'ignore'}}},  # no reason
                     {'schema': 1, 'entries': {'reboot:required': {'action': 'handle_locally', 'handler': 'nope'}}},
                     {'schema': 1, 'entries': {'site:x': {'action': 'send_inhouse_ai'}}},  # new key, no title/handling
                     {'schema': 1, 'entries': {'reboot:required': {'action': 'delete_everything'}}},
                     {'schema': 1, 'handlers': {'h': {'argv': ['relative/script']}}},
                     {'schema': 1, 'handlers': {'h': {'argv': ['/bin/x'], 'shell': 'rm -rf /'}}},
                     {'schema': 2}, ['not', 'an', 'object']):
            catalog = self.load(data if isinstance(data, dict) else {'schema': 1, 'entries': data})
            self.assertEqual(catalog['meta']['local'], 'invalid', data)
            self.assertEqual(resolve(catalog, 'reboot:required', [])['action'], 'send_inhouse_ai')
        self.local.write_text('{broken')
        self.assertEqual(load(local_path=self.local)['meta']['local'], 'invalid')

    def test_untrusted_local_file_is_ignored(self):
        def refuse(path):
            raise ValueError('Policy/procedure path must be root owned and not group/world writable')
        catalog = self.load({'schema': 1, 'entries': {'reboot:required': {'action': 'ignore', 'reason': 'x'}}}, trust=refuse)
        self.assertEqual(catalog['meta']['local'], 'invalid')
        self.assertIn('root owned', catalog['meta']['local_error'])
        self.assertEqual(resolve(catalog, 'reboot:required', [])['action'], 'send_inhouse_ai')

    def test_expired_local_entry_lapses_to_default(self):
        catalog = self.load({'schema': 1, 'entries': {
            'reboot:required': {'action': 'ignore', 'reason': 'x', 'until': '2026-12-04'}}})
        self.assertEqual(resolve(catalog, 'reboot:required', [])['action'], 'send_inhouse_ai')

    def test_role_overrides(self):
        catalog = self.load({'schema': 1,
            'handlers': {'narrow': {'argv': ['/usr/local/sbin/narrow'], 'timeout': 60}},
            'entries': {'security_check:broad_vpn_ipv6_input_acceptance': {
                'roles': {'gateway': {'action': 'handle_locally', 'handler': 'narrow'}}}}})
        key = 'security_check:broad_vpn_ipv6_input_acceptance'
        self.assertEqual(resolve(catalog, key, ['database'])['action'], 'send_inhouse_ai')
        gateway = resolve(catalog, key, ['database', 'gateway'])
        self.assertEqual((gateway['action'], gateway['handler'], gateway['role']), ('handle_locally', 'narrow', 'gateway'))

    def test_roles_from_local_catalog_or_daily_upgrade(self):
        roles_file = Path(self.tmp.name) / 'managed.json'
        roles_file.write_text(json.dumps({'roles': ['gateway', 'database', 'Bad Role']}))
        self.assertEqual(node_roles(load(local_path=None), roles_file), ['gateway', 'database'])
        catalog = self.load({'schema': 1, 'roles': ['node']})
        self.assertEqual(node_roles(catalog, roles_file), ['node'])
        self.assertEqual(node_roles(load(local_path=None), Path(self.tmp.name) / 'missing'), [])


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        local = Path(tmp.name) / 'local.json'
        local.write_text(json.dumps({'schema': 1,
            'handlers': {'fix': {'argv': ['/usr/local/sbin/fix-it', '--quiet'], 'timeout': 30}},
            'entries': {'service:*': {'action': 'handle_locally', 'handler': 'fix', 'escalate_after': 2},
                        'reboot:required': {'action': 'ignore', 'reason': 'Site reboots on Sundays'}}}))
        self.catalog = load(local_path=local)
        self.state = {}
        observe(self.state, 'service', {'x.service': 'Service failed: x.service'}, 100)
        observe(self.state, 'reboot', {'required': 'OS requires a reboot'}, 100)
        observe(self.state, 'resource', {'pressure': 'Configured resource threshold exceeded'}, 100)
        annotate(self.state, self.catalog, [])
        self.issues = self.state['issues']

    def handle(self, now, exit_code=0):
        run = Mock(return_value={'exit_code': exit_code, 'output': ''})
        trust, record = Mock(), Mock()
        detail = run_local_handler(self.state, self.catalog, [], now, run, trust, record, event)
        annotate(self.state, self.catalog, [])
        return detail, run, trust

    def test_actions_are_recorded_on_issues(self):
        self.assertEqual(self.issues['service:x.service']['action'], 'handle_locally')
        self.assertEqual(self.issues['reboot:required']['action'], 'ignore')
        self.assertEqual(self.issues['reboot:required']['ignore_reason'], 'Site reboots on Sundays')
        self.assertEqual(self.issues['resource:pressure']['action'], 'send_inhouse_ai')
        self.assertEqual(self.state['issue_catalog']['local'], 'ok')

    def test_model_only_gets_ai_issues(self):
        self.assertEqual(choose_issue(self.state, 200), 'resource:pressure')
        self.assertEqual(choose_issue(self.state, 200, requested=True), 'resource:pressure')
        del self.issues['resource:pressure']
        self.assertIsNone(choose_issue(self.state, 200, requested=True))
        self.assertIsNone(choose_trigger(self.state, {}, {}, [], 5000))

    def test_progress_leaves_non_ai_issues_alone(self):
        self.state.update(status='blocked', active_issue_key=None)
        progress(self.state, 300)
        self.assertEqual(self.issues['resource:pressure']['status'], 'blocked')
        self.assertEqual(self.issues['service:x.service']['status'], 'open')
        self.assertEqual(self.issues['reboot:required']['status'], 'open')

    def test_handler_success_waits_for_fresh_check(self):
        detail, run, trust = self.handle(200)
        run.assert_called_once_with(['/usr/local/sbin/fix-it', '--quiet', 'service:x.service'], timeout=30)
        trust.assert_called_once_with('/usr/local/sbin/fix-it')
        item = self.issues['service:x.service']
        self.assertEqual((item['status'], detail['exit_code']), ('verification_pending', 0))
        self.assertEqual(item['next_action_at'], 200 + catalog_module.RETRY_SECONDS)
        self.assertEqual(item['history'][-1]['kind'], 'local_handler')
        self.assertIsNone(self.handle(300)[0])  # not due again yet
        observe(self.state, 'service', {}, 400)
        self.assertEqual(item['status'], 'solved')

    def test_failing_handler_escalates_to_ai(self):
        self.handle(200, exit_code=1)
        item = self.issues['service:x.service']
        self.assertEqual(item['status'], 'blocked')
        self.assertIn('fix', item['blocker'])
        self.handle(200 + catalog_module.RETRY_SECONDS, exit_code=1)
        self.assertEqual(item['action'], 'send_inhouse_ai')
        self.assertTrue(item['catalog_escalated'])
        self.assertIsNone(self.handle(10 ** 6)[0])  # no third local attempt

    def test_untrusted_handler_is_not_run(self):
        run = Mock()
        def refuse(path):
            raise ValueError('not root owned')
        detail = run_local_handler(self.state, self.catalog, [], 200, run, refuse, Mock(), event)
        run.assert_not_called()
        self.assertIsNone(detail['exit_code'])
        self.assertEqual(self.issues['service:x.service']['status'], 'blocked')


class ServiceStartTests(unittest.TestCase):
    def systemd(self, unit_type='simple', stays=True, file_state='enabled', start_code=0):
        calls = []

        def call(*args):
            calls.append(args[0])
            if args[0] != 'show':
                return (start_code if args[0] == 'start' else 0), ''
            started = 'start' in calls
            crashed = started and not stays and calls.count('show') > 2
            return 0, '\n'.join(['LoadState=loaded', 'Type=' + unit_type, 'UnitFileState=' + file_state,
                                 'ActiveState=' + ('active' if started and stays else 'failed'),
                                 'Result=' + ('success' if stays else 'exit-code'), 'NRestarts=' + ('3' if crashed else '0')])
        return calls, call

    def test_service_is_started_and_must_stay_up(self):
        calls, call = self.systemd()
        self.assertEqual(service_start.start('service:worker_conntrack.service', call, Mock())[0], 0)
        self.assertIn('start', calls)
        self.assertEqual(service_start.start('service:taralink.service', self.systemd(stays=False)[1], Mock())[0], 1)
        self.assertEqual(service_start.start('service:taralink.service', self.systemd(start_code=1)[1], Mock())[0], 1)
        self.assertEqual(service_start.start('service:tarasec-x.service', self.systemd('oneshot')[1], Mock())[0], 0)
        self.assertEqual(service_start.start('service:tarasec-x.service', self.systemd('oneshot', False)[1], Mock())[0], 1)

    def test_other_units_and_switched_off_services_are_left_alone(self):
        for key, state in (('service:ssh.service', 'enabled'), ('service:tarasec-x.service --now', 'enabled'),
                           ('tarasec-x.service', 'enabled'), ('service:tarasec-x.service', 'disabled'),
                           ('service:tarasec-x.service', 'masked')):
            calls, call = self.systemd(file_state=state)
            self.assertEqual(service_start.start(key, call, Mock())[0], 2, key)
            self.assertNotIn('start', calls)

    def test_shipped_catalog_starts_a_service_before_asking_ai_or_owner(self):
        catalog = load(local_path=Path('/nonexistent'))
        state = {}
        observe(state, 'service', {'taralink.service': 'Service failed: taralink.service'}, 100)
        item = state['issues']['service:taralink.service']
        item.update(status='with_owner', next_action_at=None)  # from before the handler existed
        annotate(state, catalog, [])
        self.assertIsNone(choose_trigger(state, {}, {}, ['taralink.service'], 5000))
        run = Mock(return_value={'exit_code': 1})
        for now in (200, 200 + catalog_module.RETRY_SECONDS):
            self.assertEqual(run_local_handler(state, catalog, [], now, run, Mock(), Mock(), event)['handler'], 'service_start')
            annotate(state, catalog, [])
        self.assertEqual(run.call_args[0][0][-1], 'service:taralink.service')
        self.assertEqual(item['action'], 'send_inhouse_ai')  # two failed starts: now the AI looks for the cause

    def test_a_fault_only_a_person_can_clear_skips_the_ai_and_is_retried_quietly(self):
        self.assertEqual(catalog_module.NEEDS_PERSON, service_start.NEEDS_PERSON)
        catalog, state = load(local_path=Path('/nonexistent')), {}
        key = 'service:tarasec-hotspot-dns.service'
        observe(state, 'service', {key[8:]: 'Service failed'}, 100)
        item = state['issues'][key]
        annotate(state, catalog, [])
        run = Mock(return_value={'exit_code': 4, 'output': 'The adapter is not connected\n'})
        handle = lambda now: (run_local_handler(state, catalog, [], now, run, Mock(), Mock(), event), annotate(state, catalog, []))[0]
        handle(200)
        self.assertEqual((item['status'], item['owner_note'], item['action']),
                         ('with_owner', 'The adapter is not connected', 'handle_locally'))
        events = len(item['history'])
        self.assertIsNone(handle(300))
        self.assertIsNotNone(handle(200 + 3600))
        self.assertEqual((item['status'], len(item['history']), item['action']), ('with_owner', events, 'handle_locally'))
        run.return_value = {'exit_code': 0, 'output': 'running'}  # the adapter was plugged in
        handle(200 + 7200)
        self.assertEqual(item['status'], 'verification_pending')
        observe(state, 'service', {}, 7500)
        self.assertEqual(item['status'], 'solved')

    def test_an_upgrade_gives_a_failed_local_repair_a_new_turn_before_the_ai(self):
        from operations_issues import mark_owner_retries, hand_to_owner
        catalog, state = load(local_path=Path('/nonexistent')), {'update_facts': {'release': 1}}
        observe(state, 'service', {'taralink.service': 'Service failed'}, 100)
        item = state['issues']['service:taralink.service']
        item.update(local_attempts=2, local_attempted_at=150)
        annotate(state, catalog, [])
        self.assertEqual(item['action'], 'send_inhouse_ai')
        hand_to_owner(item, 200, 'The AI found nothing')
        mark_owner_retries(state, 210, True)
        run = Mock(return_value={'exit_code': 0})
        self.assertIsNone(run_local_handler(state, catalog, [], 220, run, Mock(), Mock(), event))
        state['update_facts'] = {'release': 2}
        mark_owner_retries(state, 300, True)
        annotate(state, catalog, [])
        self.assertEqual(run_local_handler(state, catalog, [], 400, run, Mock(), Mock(), event)['handler'], 'service_start')

    def test_stopped_services_are_found_without_blaming_optional_ones(self):
        def unit(name, active='inactive', restart='always', condition='yes', kind='simple'):
            return f'Id={name}\nType={kind}\nRestart={restart}\nActiveState={active}\nConditionResult={condition}\nConditionTimestampMonotonic=5'
        units = [unit('worker_conntrack.service'), unit('taralink.service', 'active'), unit('tarasec-a.service', restart='no'),
                 unit('tarasec-b.service', condition='no')]
        names = '\n'.join(block.split('\n')[0][3:] + ' enabled enabled' for block in units)
        run = lambda argv, timeout: {'exit_code': 0, 'output': names if argv[1] == 'list-unit-files' else '\n\n'.join(units)}
        self.assertEqual(stopped_services(run), ['worker_conntrack.service'])
        units[1] = unit('taralink.service', restart='on-failure')  # stops cleanly, but must always run
        self.assertEqual(stopped_services(run), ['worker_conntrack.service', 'taralink.service'])
        self.assertIsNone(stopped_services(lambda argv, timeout: {'exit_code': 1, 'output': ''}))


class WithheldUpgradeTaskTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.managed = root / 'managed-upgrade.json'
        self.managed.write_text('{}')
        self.result = root / 'state.json'
        for p in (patch.object(upgrade, 'MANAGED', self.managed), patch.object(upgrade, 'MANAGED_STATE', self.result)):
            p.start()
            self.addCleanup(p.stop)
        self.state = {}

    def maintain(self, now, **result):
        self.result.write_text(json.dumps({'managed_upgrade': dict(
            {'status': 'verified', 'checked_at': 1000, 'withheld_tasks': [
                {'component': 'tarakernel', 'state': 'requires_local_testing'}]}, **result)}))
        return upgrade.maintain(self.state, {}, now, Mock(), lambda p: Path(p), Mock(), Mock(), Mock())

    def test_fresh_result_raises_and_closes_issues(self):
        self.assertFalse(self.maintain(2000))
        item = self.state['issues']['upgrade_task:tarakernel']
        self.assertEqual(item['description'], 'Daily upgrade withheld tarakernel: requires local testing')
        self.maintain(3000, withheld_tasks=[])
        self.assertEqual(item['status'], 'solved')

    def test_stale_running_or_invalid_result_is_no_evidence(self):
        self.maintain(2000)
        for result in ({'checked_at': 2000 - upgrade.MANAGED_MAX_AGE - 1, 'withheld_tasks': []},
                       {'status': 'running', 'checked_at': 2000, 'withheld_tasks': []},
                       {'checked_at': 2000, 'withheld_tasks': [{'component': '../evil', 'state': 'x'}]}):
            self.maintain(2000 + 1, **result)
            self.assertEqual(self.state['issues']['upgrade_task:tarakernel']['status'], 'open', result)


    def test_managed_unit_retires_notice_issues_from_before_enrollment(self):
        from operations_issues import observe, hand_to_owner
        observe(self.state, 'upgrade', {'upgrade-coordination-v1': 'Install upgrade coordination',
                                        'ssh-honeypot-refresh-v5': 'Refresh an existing honeypot'}, 500)
        hand_to_owner(self.state['issues']['upgrade:ssh-honeypot-refresh-v5'], 600, 'test')
        self.maintain(2000)
        self.assertEqual(self.state['issues']['upgrade:upgrade-coordination-v1']['status'], 'solved')
        owner = self.state['issues']['upgrade:ssh-honeypot-refresh-v5']
        self.assertEqual(owner['status'], 'with_owner')
        self.assertIs(owner['detected'], False, 'the owner case shows it can be settled')

    def test_managed_unit_retires_notice_issues_without_a_fresh_result(self):
        from operations_issues import observe
        observe(self.state, 'upgrade', {'upgrade-coordination-v1': 'Install upgrade coordination'}, 500)
        self.maintain(2000, checked_at=2000 - upgrade.MANAGED_MAX_AGE - 1)
        self.assertEqual(self.state['issues']['upgrade:upgrade-coordination-v1']['status'], 'solved')

if __name__ == '__main__':
    unittest.main()
