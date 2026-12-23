import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
import json
import tempfile
import unittest
import operations_commands as oc
import operations_command_flow as flow

DECISION = dict(reason='Restart failed unit', expected_result='unit active', recovery_plan='stop it again',
                task_state={})
ARGV = ['/usr/bin/systemctl', 'restart', 'tarasec-demo.service']


class FakeDB:
    """Python model of operations_commands_bridge.pl semantics."""
    def __init__(self):
        self.rules, self.asks, self.calls = {}, {}, []

    def __call__(self, changes):
        self.calls.append(changes)
        for r in changes.get('rules_insert', []):
            self.rules.setdefault(r['key'], dict(key=r['key'], argv=r['argv'], params=r.get('params', {}),
                                                 flag=r['flag'], source=r['source']))
        for m in changes.get('mirror_flags', []):
            r = self.rules.get(m['key'])
            if r and r['source'] in ('base', 'soc') and not r.get('admin_changed'):
                r['flag'] = m['flag']
        for f in changes.get('flag_set', []):
            if f['key'] in self.rules:
                self.rules[f['key']]['flag'] = f['flag']
        for a in changes.get('asks_insert', []):
            self.asks.setdefault(a['ask_id'], dict(ask_id=a['ask_id'], argv=a['argv'], argv_sha256=a['argv_sha256'],
                                                   approver=a['approver'], decision='pending', consumed=False))
        for d in changes.get('asks_decide', []):
            ask = self.asks[d['ask_id']]
            if ask['decision'] == 'pending' and not ask['consumed']:
                ask.update(decision=d['decision'], decided_via='ai', decided_by=d['by'])
        for d in changes.get('asks_finish', []):
            ask = self.asks[d['ask_id']]
            if d.get('decision') in ('expired', 'rejected'):
                ask['decision'] = d['decision']
            ask['consumed'] = True
        return {'rules': [{k: v for k, v in r.items() if k != 'admin_changed'} for r in self.rules.values()],
                'asks': [dict(a) for a in self.asks.values() if not a['consumed']]}


class FlowTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.record = Path(self.dir.name) / 'record.json'
        self.db = FakeDB()
        self.clock = [1000.0]
        self.events = []

    def tearDown(self):
        self.dir.cleanup()

    def registry(self):
        return flow.Registry(record_path=self.record, authority_path=Path(self.dir.name) / 'absent.json',
                             sync=self.db, now=lambda: self.clock[0]).refresh()

    def test_full_lifecycle_run_once_then_asked_again(self):
        reg = self.registry()
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'ask')
        entry, created = flow.ask_for(reg, ARGV, oc.best_match(reg.rules, ARGV), DECISION, 'service:x', self.events.append)
        self.assertTrue(created)
        self.assertIn(entry['ask_id'], json.loads(self.record.read_text())['pending'])  # record written
        self.assertEqual(self.db.asks[entry['ask_id']]['decision'], 'pending')        # then mirrored
        self.assertEqual(flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)[1], False)  # deduped
        # an admin chooses Run in Gatekeeper
        self.db.asks[entry['ask_id']].update(decision='run', decided_via='gatekeeper', decided_by='admin')
        reg = self.registry()
        finish, flags, approved = flow.collect_decisions(reg, self.events.append)
        self.assertEqual([a['ask_id'] for a in approved], [entry['ask_id']])
        self.assertEqual(flags, [])
        self.assertEqual(reg.record['pending'], {})

    def test_forged_always_run_from_gatekeeper_is_rejected(self):
        reg = self.registry()
        entry, _ = flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)
        self.db.asks[entry['ask_id']].update(decision='always_run', decided_via='gatekeeper', decided_by='x')
        reg = self.registry()
        finish, flags, approved = flow.collect_decisions(reg, self.events.append)
        self.assertEqual(approved, [])
        self.assertEqual(finish[0]['decision'], 'rejected')
        self.assertEqual(reg.record['always_run'], {})

    def test_never_choice_blocks_future_proposals(self):
        reg = self.registry()
        entry, _ = flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)
        self.db.asks[entry['ask_id']].update(decision='never', decided_via='gatekeeper', decided_by='admin')
        reg = self.registry()
        finish, flags, approved = flow.collect_decisions(reg, self.events.append)
        reg.save(); reg.refresh({'asks_finish': finish, 'flag_set': flags})
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'never')

    def test_db_edit_to_always_run_fires_tripwire_and_is_not_trusted(self):
        reg = self.registry()
        flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)
        key = next(k for k, r in self.db.rules.items() if r['argv'] == ARGV)
        self.db.rules[key]['flag'] = 'always_run'           # attacker edits the DB
        reg = self.registry()
        self.assertIn(('always_run_without_record', key), reg.findings)
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'ask')
        state = {}
        flow.report_tamper(reg, state, lambda s, c, f: s.setdefault('issues', {}).update({c + ':' + k: v for k, v in f.items()}), self.events.append)
        self.assertIn('security:command-tamper', state['issues'])
        self.assertEqual(self.db.rules[key]['flag'], 'always_run')  # silent: row left in place

    def test_planted_and_changed_asks_are_never_acted_on(self):
        reg = self.registry()
        entry, _ = flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)
        self.db.asks[entry['ask_id']].update(argv=['/usr/bin/bash', '-c', 'evil'], decision='run', decided_via='gatekeeper')
        self.db.asks['00000000-0000-4000-8000-000000000000'] = dict(ask_id='00000000-0000-4000-8000-000000000000',
            argv=['/usr/bin/id'], argv_sha256=oc.argv_sha256(['/usr/bin/id']), approver='operator',
            decision='run', decided_via='gatekeeper', consumed=False)
        reg = self.registry()
        kinds = {kind for kind, _ in reg.findings}
        self.assertTrue({'pending_ask_changed', 'ask_without_record'} <= kinds)
        self.assertEqual(flow.collect_decisions(reg, self.events.append)[2], [])

    def test_unanswered_ask_expires(self):
        reg = self.registry()
        entry, _ = flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)
        self.clock[0] += 3601
        reg = self.registry()
        finish, _, _ = flow.collect_decisions(reg, self.events.append)
        self.assertEqual(finish[0], {'ask_id': entry['ask_id'], 'decision': 'expired', 'outcome': 'expired', 'at': self.clock[0]})

    def test_tightening_in_db_drops_recorded_always_run(self):
        reg = self.registry()
        key = oc.rule_key(ARGV, {})
        self.db.rules[key] = dict(key=key, argv=ARGV, params={}, flag='always_run', source='learned')
        reg.record['always_run'][key] = {'argv': ARGV, 'params': {}}
        reg.save()
        self.assertEqual(oc.evaluate(ARGV, self.registry().rules, oc.load_record(self.record))[0], 'run')
        self.db.rules[key]['flag'] = 'always_ask'      # admin tightens in Gatekeeper
        self.registry()
        self.db.rules[key]['flag'] = 'always_run'      # later flipped back in the DB
        reg = self.registry()
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'ask')
        self.assertIn(('always_run_without_record', key), reg.findings)

    def test_admin_can_tighten_a_base_rule(self):
        self.registry()
        base_rule = next(r for r in self.db.rules.values() if r['source'] == 'base' and r['flag'] == 'always_ask'
                         and r['argv'][1] == 'restart')
        base_rule.update(flag='never', admin_changed=True)   # Gatekeeper sets flagChangedVia
        reg = self.registry()
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'never')

    def test_base_never_cannot_be_relaxed_in_db(self):
        reg = self.registry()
        never = ['/usr/sbin/nft', 'flush', 'ruleset']
        key = oc.rule_key(never, {})
        self.db.rules[key].update(flag='always_ask', admin_changed=True)
        reg = self.registry()
        self.assertEqual(oc.evaluate(never, reg.rules, reg.record)[0], 'never')


class AiApprovalTest(unittest.TestCase):
    PAID = {'model_provider': 'openai', 'openai_model': 'test-model'}

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.record = Path(self.dir.name) / 'record.json'
        authority = Path(self.dir.name) / 'authority.json'
        authority.write_text(json.dumps({'ask': {'default_approver': 'ai', 'ai_delay_seconds': 600, 'expires_seconds': 3600},
                                         'roles': {'operator': {'channels': ['gatekeeper']}},
                                         'channels': {'gatekeeper': {'trust': 'unverified', 'choices': ['no', 'never', 'run', 'always_ask']}}}))
        self.authority = authority
        self._trusted = oc._trusted_file
        oc._trusted_file = lambda p: json.loads(Path(p).read_text())
        self.db, self.clock, self.events, self.calls = FakeDB(), [1000.0], [], []

    def tearDown(self):
        oc._trusted_file = self._trusted
        self.dir.cleanup()

    def registry(self):
        return flow.Registry(record_path=self.record, authority_path=self.authority, sync=self.db,
                             now=lambda: self.clock[0]).refresh()

    def model(self, verdict):
        def ask(policy, prompt):
            self.calls.append(prompt)
            return {'verdict': verdict, 'reason': 'checked'}
        return ask

    def tick(self, paid, model, reserve=lambda state, policy: True):
        reg = self.registry()
        decide = flow.ai_decisions(reg, {}, paid, model, reserve, self.events.append)
        if decide:
            reg.save(); reg.refresh({'asks_decide': decide})
        return reg, decide, flow.collect_decisions(reg, self.events.append)

    def new_ask(self):
        reg = self.registry()
        return flow.ask_for(reg, ARGV, None, DECISION, 'service:x', self.events.append)[0]

    def test_waits_for_delay_then_ai_run_is_approved_with_provenance(self):
        entry = self.new_ask()
        self.assertEqual(entry['approver'], 'ai')
        _, decide, _ = self.tick(self.PAID, self.model('run'))
        self.assertEqual(decide, [])                         # people get the first 600 s
        self.clock[0] += 601
        reg, decide, (finish, flags, approved) = self.tick(self.PAID, self.model('run'))
        self.assertEqual([a['ask_id'] for a in approved], [entry['ask_id']])
        self.assertEqual(flags, [])                          # the AI never changes rules
        self.assertEqual(approved[0]['ai_provenance']['model'], 'test-model')
        self.assertTrue(approved[0]['ai_provenance']['external_data_shared'])
        self.assertIn(json.dumps(ARGV), self.calls[0])

    def test_no_paid_tier_or_budget_keeps_ask_open_for_people(self):
        entry = self.new_ask()
        self.clock[0] += 601
        self.tick(None, self.model('run'))
        self.tick(self.PAID, self.model('run'), reserve=lambda state, policy: False)
        self.assertEqual(self.calls, [])
        self.assertIn(entry['ask_id'], oc.load_record(self.record)['pending'])

    def test_forged_ai_decision_in_db_is_rejected(self):
        entry = self.new_ask()
        self.db.asks[entry['ask_id']].update(decision='run', decided_via='ai', decided_by='openai:x')
        _, _, (finish, _, approved) = self.tick(None, self.model('run'))
        self.assertEqual(approved, [])
        self.assertEqual(finish[0]['decision'], 'rejected')

    def test_person_answering_first_wins(self):
        entry = self.new_ask()
        self.clock[0] += 601
        self.db.asks[entry['ask_id']].update(decision='no', decided_via='gatekeeper', decided_by='admin')
        reg = self.registry()
        finish, _, approved = flow.collect_decisions(reg, self.events.append)   # same tick, people first
        reg.save()
        self.assertEqual(flow.ai_decisions(reg, {}, self.PAID, self.model('run'), lambda s, p: True, self.events.append), [])
        self.assertEqual((approved, finish[0]['outcome']), ([], 'declined_reopenable'))

    def test_declined_command_reopens_for_manual_review(self):
        entry = self.new_ask()
        ask_id = entry['ask_id']
        self.clock[0] += 601
        row = self.db.asks[ask_id]
        row.update(decision='no', decided_via='gatekeeper', decided_by='admin')
        reg, _, (finish, _, approved) = self.tick(None, self.model('run'))
        self.assertEqual(approved, [])
        reg.save()
        reg.refresh({'asks_finish': finish})

        row.update(decision='pending', decided_via=None, decided_by=None,
                   outcome='reopened', consumed=False)
        reg, decide, (_, _, approved) = self.tick(self.PAID, self.model('run'))
        self.assertEqual((decide, approved), ([], []))
        self.assertEqual(reg.record['pending'][ask_id]['deadline'], entry['deadline'])
        self.assertEqual(self.calls, [])

        row.update(decision='run', decided_via='gatekeeper', decided_by='admin')
        _, _, (_, flags, approved) = self.tick(self.PAID, self.model('run'))
        self.assertEqual(flags, [])
        self.assertEqual([ask['argv'] for ask in approved], [ARGV])

    def test_invalid_ai_reply_keeps_ask_open(self):
        entry = self.new_ask()
        self.clock[0] += 601
        _, decide, (_, _, approved) = self.tick(self.PAID, self.model('never'))
        self.assertEqual((decide, approved), ([], []))
        self.assertIn(entry['ask_id'], oc.load_record(self.record)['pending'])


class SocPackTest(unittest.TestCase):
    SEED = bytes(range(1, 33))
    OTHER = bytes(range(2, 34))

    def setUp(self):
        import operations_rule_packs as packs
        self.packs = packs
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        self.record, self.pack_dir, self.authority = root / 'record.json', root / 'soc', root / 'authority.json'
        self.pack_dir.mkdir()
        _, public = packs.sign_pack(self.SEED, b'{}')
        self.public = public.hex()
        self.delegate(False)
        self._trusted = oc._trusted_file
        oc._trusted_file = lambda p: json.loads(Path(p).read_text())
        self.db, self.clock = FakeDB(), [1000.0]

    def tearDown(self):
        oc._trusted_file = self._trusted
        self.dir.cleanup()

    def delegate(self, may):
        self.authority.write_text(json.dumps({'soc_packs': {'soc-a': {'key': self.public, 'may_set_always_run': may}}}))

    def write_pack(self, rules, version=1, name='soc-a', seed=None, overrides=None, file='soc-a.json'):
        body = json.dumps({'pack': name, 'version': version, 'rules': rules, 'overrides': overrides or []}).encode()
        signed, _ = self.packs.sign_pack(seed or self.SEED, body)
        (self.pack_dir / file).write_text(json.dumps(signed))
        return signed

    def registry(self):
        return flow.Registry(record_path=self.record, authority_path=self.authority, sync=self.db,
                             now=lambda: self.clock[0], pack_dir=self.pack_dir).refresh()

    def test_sign_verify_and_tampering(self):
        signed = self.write_pack([])
        self.assertEqual(self.packs.verify_pack(signed, bytes.fromhex(self.public))['pack'], 'soc-a')
        body = bytearray(self.packs._unb64u(signed['body'])); body[2] ^= 1
        for bad in (dict(signed, body=self.packs._b64u(bytes(body))), dict(signed, kid='0' * 32)):
            with self.assertRaises(ValueError):
                self.packs.verify_pack(bad, bytes.fromhex(self.public))

    def test_pack_never_applies_and_undelegated_always_run_still_asks(self):
        self.write_pack([{'argv': ['/usr/bin/id'], 'flag': 'never'}, {'argv': ARGV, 'flag': 'always_run'}])
        reg = self.registry()
        self.assertEqual(reg.pack_status[0]['status'], 'active')
        self.assertEqual(oc.evaluate(['/usr/bin/id'], reg.rules, reg.record)[0], 'never')
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'ask')
        self.assertEqual(reg.findings, [])

    def test_delegated_always_run_runs_and_is_dropped_when_pack_goes(self):
        self.delegate(True)
        self.write_pack([{'argv': ARGV, 'flag': 'always_run'}])
        reg = self.registry()
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'run')
        self.assertEqual(reg.findings, [])
        (self.pack_dir / 'soc-a.json').unlink()
        reg = self.registry()
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'ask')

    def test_rollback_altered_version_wrong_key_and_name_refused(self):
        self.write_pack([], version=2)
        self.registry()
        for kwargs in ({'version': 1}, {'version': 2, 'rules': [{'argv': ['/usr/bin/id'], 'flag': 'never'}]},
                       {'version': 3, 'seed': self.OTHER}, {'version': 3, 'name': 'soc-b'}):
            with self.subTest(kwargs=kwargs):
                args = dict({'rules': []}, **kwargs)
                self.write_pack(args.pop('rules'), **args)
                self.assertEqual(self.registry().pack_status[0]['status'], 'refused')

    def test_soc_cannot_relax_base_never_and_db_can_only_tighten(self):
        never = ['/usr/sbin/nft', 'flush', 'ruleset']
        self.write_pack([{'argv': never, 'flag': 'always_ask'}, {'argv': ARGV, 'flag': 'always_ask'}])
        reg = self.registry()
        self.assertEqual(oc.evaluate(never, reg.rules, reg.record)[0], 'never')
        key = oc.rule_key(ARGV, {})
        self.db.rules[key].update(flag='never', admin_changed=True)
        reg = self.registry()
        self.assertEqual(oc.evaluate(ARGV, reg.rules, reg.record)[0], 'never')

    def test_pack_approver_overrides_apply_after_owner_overrides(self):
        self.write_pack([], overrides=[{'match': ['/usr/bin/systemctl', '{*}'], 'approver': 'soc'}])
        reg = self.registry()
        self.assertEqual(oc.approver_for(reg.authority, ARGV), 'soc')
        self.assertEqual(oc.approver_for(reg.authority, ['/usr/bin/id']), 'operator')


if __name__ == '__main__':
    unittest.main()
