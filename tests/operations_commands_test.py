import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
import json
import tempfile
import unittest
import operations_commands as oc

DECISION = dict(reason='Restart failed unit', expected_result='unit active', recovery_plan='stop it again')


def rule(argv, flag, params=None, source='local'):
    return oc.normalize_rule({'argv': argv, 'params': params or {}, 'flag': flag}, source)


class MatchingTest(unittest.TestCase):
    def test_placeholders_tail_and_specificity(self):
        broad = rule(['/usr/bin/systemctl', 'restart', '{unit}'], 'always_ask', {'unit': '^[a-z-]+\\.service$'})
        exact = rule(['/usr/bin/systemctl', 'restart', 'tarasec-x.service'], 'always_run')
        never = rule(['/usr/bin/systemctl', '{*}'], 'never')
        rules = [broad, exact, never]
        self.assertIs(oc.best_match(rules, ['/usr/bin/systemctl', 'restart', 'tarasec-x.service']), exact)
        self.assertIs(oc.best_match(rules, ['/usr/bin/systemctl', 'restart', 'other.service']), broad)
        self.assertIs(oc.best_match(rules, ['/usr/bin/systemctl', 'restart', 'Bad;rm']), never)
        self.assertIsNone(oc.best_match(rules, ['/usr/bin/true']))

    def test_ties_go_to_the_stricter_flag(self):
        a = rule(['/bin/x', '{a}'], 'always_ask', {'a': '.*'})
        b = rule(['/bin/x', '{b}'], 'never', {'b': '.*'})
        self.assertIs(oc.best_match([a, b], ['/bin/x', 'y']), b)

    def test_invalid_rules_rejected(self):
        for bad in ({'argv': ['relative'], 'flag': 'never'},
                    {'argv': ['/bin/x', '{*}'], 'flag': 'always_ask'},
                    {'argv': ['/bin/x', '{p}'], 'flag': 'always_ask'},
                    {'argv': ['/bin/x'], 'flag': 'sometimes'}):
            with self.assertRaises(ValueError):
                oc.normalize_rule(bad, 'local')

    def test_base_pack_loads_and_may_not_grant_always_run(self):
        rules = oc.load_base_pack()
        self.assertTrue(any(r['flag'] == 'never' for r in rules))
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
            json.dump({'rules': [{'argv': ['/bin/true'], 'flag': 'always_run'}]}, handle)
        with self.assertRaises(ValueError):
            oc.load_base_pack(handle.name)

    def test_local_cannot_relax_a_base_never(self):
        base = [rule(['/usr/sbin/nft', 'flush', 'ruleset'], 'never', source='base')]
        local = [rule(['/usr/sbin/nft', 'flush', 'ruleset'], 'always_ask')]
        self.assertEqual(oc.merge_rules(base, local)[0]['flag'], 'never')


class AuthorityTest(unittest.TestCase):
    def authority(self, **ask):
        raw = json.loads(json.dumps(oc.DEFAULT_AUTHORITY))
        raw['ask'].update(ask)
        raw['roles'] = {'operator': {'channels': ['gatekeeper', 'app']}, 'soc': {'channels': ['app']}}
        raw['channels'] = {'gatekeeper': {'trust': 'unverified', 'choices': ['no', 'never', 'run', 'always_ask']},
                           'app': {'trust': 'verified'}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'a.json'
            path.write_text(json.dumps(raw))
            original = oc._trusted_file
            oc._trusted_file = lambda p: json.loads(Path(p).read_text())
            try:
                return oc.load_authority(path)
            finally:
                oc._trusted_file = original

    def test_defaults_and_overrides(self):
        authority = self.authority(default_approver='soc', overrides=[
            {'match': ['/usr/bin/systemctl', 'restart', '{unit}'], 'params': {'unit': '.*'}, 'approver': 'ai'}])
        self.assertEqual(oc.approver_for(authority, ['/usr/bin/systemctl', 'restart', 'x']), 'ai')
        self.assertEqual(oc.approver_for(authority, ['/usr/bin/true']), 'soc')

    def test_human_review_fallback_forces_operator_even_when_default_is_ai(self):
        authority = self.authority(default_approver='ai')
        entry = oc.new_ask({'pending': {}, 'always_run': {}}, ['/usr/bin/true'], None,
            dict(reason='Fallback proposal', expected_result='Rule installed', recovery_plan='Restore old rule',
                 operator_review_required=True), 'security_check:broad_vpn_input_acceptance', authority, now=1)
        self.assertEqual(entry['approver'], 'operator')
        self.assertTrue(entry['manual_review'])

    def test_unverified_channel_may_never_offer_always_run(self):
        raw = {'channels': {'gatekeeper': {'trust': 'unverified', 'choices': ['always_run']}}}
        original = oc._trusted_file
        oc._trusted_file = lambda p: raw
        try:
            with tempfile.NamedTemporaryFile() as handle, self.assertRaises(ValueError):
                oc.load_authority(handle.name)
        finally:
            oc._trusted_file = original

    def test_channel_choices_follow_ladder(self):
        authority = self.authority()
        self.assertEqual(set(oc.channel_choices(authority, 'soc')), {'gatekeeper', 'app'})
        self.assertNotIn('always_run', oc.channel_choices(authority, 'soc')['gatekeeper'])
        self.assertIn('always_run', oc.channel_choices(authority, 'operator')['app'])
        # soc reaches only the app; an operator-routed ask is not offered to soc identities
        self.assertEqual(set(oc.channel_choices(authority, 'operator')), {'gatekeeper', 'app'})


class RecordAndDecisionTest(unittest.TestCase):
    def setUp(self):
        self.authority = AuthorityTest.authority(AuthorityTest())
        self.record = {'pending': {}, 'always_run': {}}
        self.argv = ['/usr/bin/systemctl', 'restart', 'tarasec-x.service']

    def test_unknown_command_is_asked_and_always_run_needs_record(self):
        self.assertEqual(oc.evaluate(self.argv, [], self.record)[0], 'ask')
        planted = rule(self.argv, 'always_run')
        self.assertEqual(oc.evaluate(self.argv, [planted], self.record)[0], 'ask')
        self.assertEqual(oc.tripwire([planted], [], self.record), [('always_run_without_record', planted['key'])])
        self.record['always_run'][planted['key']] = {'argv': planted['argv'], 'params': {}}
        self.assertEqual(oc.evaluate(self.argv, [planted], self.record)[0], 'run')
        self.assertEqual(oc.tripwire([planted], [], self.record), [])

    def test_never_blocks(self):
        self.assertEqual(oc.evaluate(self.argv, [rule(self.argv, 'never')], self.record)[0], 'never')

    def test_decision_verification_and_application(self):
        entry = oc.new_ask(self.record, self.argv, None, DECISION, 'service:x', self.authority, now=1000)
        row = dict(argv_sha256=entry['argv_sha256'], approver=entry['approver'], argv=self.argv,
                   decision='run', decided_via='gatekeeper')
        self.assertEqual(oc.verify_decision(entry, row, self.authority, now=1001), 'run')
        for bad, reason in ((dict(row, argv_sha256='0' * 64), 'changed'),
                            (dict(row, decision='always_run'), 'not allowed'),
                            (dict(row, decided_via='email'), 'Unknown')):
            with self.assertRaisesRegex(ValueError, reason):
                oc.verify_decision(entry, bad, self.authority, now=1001)
        with self.assertRaisesRegex(ValueError, 'expired'):
            oc.verify_decision(entry, row, self.authority, now=1000 + 3601)
        app_row = dict(row, decision='always_run', decided_via='app')
        self.assertEqual(oc.verify_decision(entry, app_row, self.authority, now=1001), 'always_run')
        self.assertEqual(oc.apply_choice(self.record, entry, 'always_run'), 'always_run')
        self.assertIn(entry['rule_key'], self.record['always_run'])
        self.assertEqual(self.record['pending'], {})

    def test_tampered_pending_ask_and_deleted_rule_fire_tripwire(self):
        entry = oc.new_ask(self.record, self.argv, None, DECISION, 'service:x', self.authority, now=1000)
        row = dict(ask_id=entry['ask_id'], argv_sha256=entry['argv_sha256'], approver='operator',
                   argv=['/usr/bin/bash', '-c', 'evil'])
        self.assertIn(('pending_ask_changed', entry['ask_id']), oc.tripwire([], [row], self.record))
        self.record['always_run']['k' * 64] = {'argv': ['/bin/true'], 'params': {}}
        self.assertIn(('recorded_rule_deleted', 'k' * 64), oc.tripwire([], [], self.record))

    def test_argv_hash_matches_spec(self):
        self.assertEqual(oc.argv_sha256(['a', 'b']), __import__('hashlib').sha256(b'a\x00b\x00').hexdigest())



class ApprovalSchemaTest(unittest.TestCase):
    def test_paid_model_payload_uses_strict_two_choice_schema(self):
        from operations_model import direct_payload, APPROVAL_SCHEMA
        payload = direct_payload({'openai_model': 'm'}, 'prompt', APPROVAL_SCHEMA, 'tarasec_command_approval')
        schema = payload['response_format']['json_schema']
        self.assertEqual(schema['name'], 'tarasec_command_approval')
        self.assertTrue(schema['strict'])
        self.assertEqual(schema['schema']['properties']['verdict']['enum'], ['run', 'no'])
        self.assertEqual(direct_payload({'openai_model': 'm'}, 'p')['response_format']['json_schema']['name'],
                         'tarasec_operations_decision')


if __name__ == '__main__':
    unittest.main()
