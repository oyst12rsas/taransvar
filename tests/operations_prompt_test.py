import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'misc'))
import unittest
from operations_prompt import build_prompt, validate_decision, progress_feedback

class PromptTest(unittest.TestCase):
    def decision(self):
        return dict(action='command',reason='Requesting syntax check',argv=['/usr/bin/bash','-n','/example'],
            expected_result='syntax valid',recovery_plan='read only',task_state=dict(goal='test',verified=[],pending=[],blockers=[],next_check='read result'))
    def test_demo_prompt_preserves_evidence_and_empty_registry_permission(self):
        text=build_prompt(dict(mode='demo',execute=True,allow_experimental_commands=True),
            {},{'gateway_startup':dict(marker='AUDI_TRACE_API_02',mode='0o664')},{},{},{})
        self.assertIn('command action is ENABLED',text)
        self.assertIn('AUDI_TRACE_API_02',text)
        self.assertIn('0o664',text)
        self.assertIn('Eligible procedures: {}',text)
    def test_old_blocker_and_next_check_are_not_reintroduced(self):
        previous=dict(goal='Maintain',verified=['Checked logs'],blockers=['STALE_BLOCKER'],next_check='STALE_NEXT')
        text=build_prompt(dict(mode='demo',execute=True,allow_experimental_commands=True),{},{},previous,{},{})
        self.assertNotIn('STALE_BLOCKER',text);self.assertNotIn('STALE_NEXT',text)
        self.assertIn('Checked logs',text);self.assertEqual(previous['blockers'],['STALE_BLOCKER'])
    def test_prompt_ends_with_decision_shape_not_gate_object(self):
        text=build_prompt(dict(mode='demo'),{},{},{},{},{})
        tail=text[text.rindex('Current worker gate assessment'):]
        output=tail[tail.index('Output format'):]
        self.assertIn('"action"',output);self.assertIn('"task_state"',output)
        self.assertNotIn('quiet_time_satisfied',output)
        self.assertTrue(text.rstrip().endswith('Return JSON only.'))
    def test_large_evidence_is_clipped_to_fit_the_model_limit(self):
        from operations_prompt import request_bytes, DEFAULT_MAX_PROMPT_BYTES
        issue={'key':'service:demo.service','status':'pending','description':'demo.service failed'}
        snapshot={'focus_issue_key':'service:demo.service','issues':[issue],'journal':'x'*20000,'units':['y'*9000]}
        text=build_prompt(dict(mode='demo'),snapshot,{'listeners':'z'*15000},{},{},{})
        self.assertLessEqual(request_bytes(text),DEFAULT_MAX_PROMPT_BYTES)
        self.assertIn('chars clipped',text)
        self.assertIn('demo.service failed',text)
        self.assertTrue(text.rstrip().endswith('Return JSON only.'))
        self.assertEqual(len(snapshot['journal']),20000)  # caller's evidence untouched
    def test_limit_applies_to_the_posted_body_not_the_prompt_text(self):
        import json
        from operations_prompt import request_bytes, flowise_body, DEFAULT_MAX_PROMPT_BYTES
        # JSON-heavy, non-ASCII evidence: the double-encoded body is much larger than the text.
        units=[{'unit':'demo-%d.service'%i,'state':'failed','note':'Gatekeeper → "Report"'} for i in range(400)]
        text=build_prompt(dict(mode='demo'),{'units':units},{},{},{},{})
        body=flowise_body(text,'7c4f'*9,'100.68.165.190')
        self.assertLessEqual(len(body),DEFAULT_MAX_PROMPT_BYTES)
        self.assertLessEqual(len(body),request_bytes(text))
        self.assertGreater(request_bytes(text),len(json.dumps({'question':text}).encode()))
        self.assertIn('more items clipped',text)
        # The body still carries the prompt and trace for the dispatcher.
        inner=json.loads(json.loads(body)['question'])
        self.assertEqual(inner['question'],text);self.assertEqual(inner['type'],'tarasec_request_trace')
        # The trigger travels with the trace and fits the same limit.
        body=flowise_body(text,'7c4f'*9,'100.68.165.190','persistent_resource_pressure')
        self.assertLessEqual(len(body),DEFAULT_MAX_PROMPT_BYTES)
        self.assertEqual(json.loads(json.loads(body)['question'])['trigger'],'persistent_resource_pressure')
    def test_focus_issue_survives_list_clipping(self):
        from operations_prompt import request_bytes
        issues=[{'key':'service:s%d.service'%i,'status':'blocked','description':'"s%d" failed → retry'%i} for i in range(60)]
        snapshot={'focus_issue_key':'service:s59.service','issues':issues,'units':[{'u':'x%d'%i} for i in range(300)]}
        text=build_prompt(dict(mode='demo',max_prompt_bytes=16000),snapshot,{},{},{},{})
        self.assertLessEqual(request_bytes(text),16000)
        self.assertIn('s59.service',text);self.assertIn('more issues clipped',text)
    def test_small_request_is_not_clipped_and_limit_is_configurable(self):
        from operations_prompt import request_bytes
        snapshot={'journal':'x'*12000}
        self.assertNotIn('chars clipped',build_prompt(dict(mode='demo'),snapshot,{},{},{},{}))
        # The limit counts the double-encoded posted body, so the fixed template alone is ~9.5 KB.
        text=build_prompt(dict(mode='demo',max_prompt_bytes=12000),{'journal':'x'*20000},{},{},{},{})
        self.assertIn('chars clipped',text);self.assertLessEqual(request_bytes(text),12000)
        self.assertNotIn('chars clipped',build_prompt(dict(mode='demo',max_prompt_bytes=10),{'journal':'x'*12000},{},{},{},{}))  # below 8000 falls back to the default
    def test_focus_issue_is_restated_near_the_end(self):
        snapshot={'focus_issue_key':'service:a.service','issues':[
            {'key':'service:b.service','status':'pending','description':'b failed'},
            {'key':'service:a.service','status':'blocked','description':'a failed'}]}
        text=build_prompt(dict(mode='demo'),snapshot,{},{},{},{})
        tail=text[text.rindex('Focus issue'):]
        self.assertIn('service:a.service',tail);self.assertNotIn('b failed',tail)
        self.assertLess(text.rindex('Focus issue'),text.rindex('Output format'))
        self.assertNotIn('Focus issue',build_prompt(dict(mode='demo'),{},{},{},{},{}))
    def test_only_routine_tier_may_escalate(self):
        esc=dict(action='escalate',reason='Unclear root cause',task_state=dict(goal='g',verified=[],pending=[],blockers=[],next_check='n'))
        self.assertEqual(validate_decision(esc)['action'],'escalate')
        with self.assertRaises(ValueError):
            validate_decision(esc,allow_escalate=False)
        routine=build_prompt(dict(mode='demo'),{},{},{},{},{})
        self.assertIn('return action "escalate"',routine)
        paid=build_prompt(dict(mode='demo',_tier='escalated'),{'routine_escalation':'ROUTINE_REASON'},{},{},{},{})
        self.assertIn('ROUTINE_REASON',paid)
        self.assertNotIn('escalate)',paid[paid.index('Output format'):])
        self.assertNotIn(', escalate',paid[paid.index('Output format'):])
    def test_only_usable_actions_are_offered_with_examples(self):
        text=build_prompt(dict(mode='inspect'),{},{},{},{},{})
        output=text[text.index('Output format'):]
        for absent in ('diagnostic','procedure','tool,','command'):
            self.assertNotIn(absent,output.split('"action" (one of ')[1].split(')')[0])
        text=build_prompt(dict(mode='demo'),{},{},{},{'p1':{}},{'ssh_access':{}})
        output=text[text.index('Output format'):]
        self.assertIn('"diagnostic": "ssh_access"',output);self.assertIn('"procedure": "p1"',output)
    def test_catalog_actions_require_their_name(self):
        for action in ('procedure','diagnostic','tool'):
            with self.assertRaises(ValueError):
                validate_decision(dict(action=action,reason='r',task_state=dict(goal='g',verified=[],pending=[],blockers=[],next_check='n')))
    def test_production_cannot_receive_demo_permission(self):
        text=build_prompt(dict(mode='production',execute=True,allow_experimental_commands=True),{},{},{},{},{})
        self.assertIn('command action is DISABLED',text)
    def test_boolean_verified_is_rejected(self):
        value=self.decision();value['task_state']['verified']=False
        with self.assertRaises(ValueError):validate_decision(value)
    def test_correct_schema_is_accepted(self):
        validate_decision(self.decision())
    def test_command_requires_recovery(self):
        value=self.decision();value.pop('recovery_plan')
        with self.assertRaises(ValueError):validate_decision(value)

    def test_nested_command_is_normalized_without_mutating_input(self):
        value=self.decision()
        nested={field:value.pop(field) for field in ('argv','expected_result','recovery_plan')}
        value['command']=nested
        result=validate_decision(value)
        self.assertEqual(result['argv'],nested['argv'])
        self.assertNotIn('command',result)
        self.assertIn('command',value)
    def test_conflicting_command_fields_rejected(self):
        value=self.decision();value['command']={'argv':['/bin/false']}
        with self.assertRaises(ValueError):validate_decision(value)

class ProgressTest(unittest.TestCase):
    def setUp(self):
        self.policy=dict(mode='demo',execute=True,allow_experimental_commands=True)
        self.evidence={'gateway_startup':{'result':{'properties':{
            'ActiveState':'failed','executable':{'exists':True,'executable_by_root':False}}}}}
        self.report=dict(action='report',reason='Gateway failure blocks progress',task_state=dict(
            goal='Inspect',verified=[],pending=[],blockers=['Gateway failed'],next_check=''))
    def test_empty_failure_report_is_challenged(self):
        self.assertIsNotNone(progress_feedback(self.report,self.policy,self.evidence))
    def test_concrete_prerequisite_with_next_check_is_accepted(self):
        self.report['task_state']['blockers']=['Quiet-time collector not configured']
        self.report['task_state']['next_check']='Configure and validate the activity collector before mutations'
        self.report['prerequisite']=dict(kind='quiet_time',detail='Activity collector not configured',
            next_check='Configure and validate collector before mutations')
        self.assertIsNone(progress_feedback(self.report,self.policy,self.evidence))
    def test_audi_vague_next_check_is_rejected_even_with_pending(self):
        self.report['task_state']['next_check']='After diagnosing the log sizes.'
        self.report['task_state']['pending']=['Investigate gateway']
        self.assertIsNotNone(progress_feedback(self.report,self.policy,self.evidence))
    def test_incomplete_or_unknown_prerequisite_is_rejected(self):
        for prerequisite in ({'kind':'quiet_time'},dict(kind='failed_gateway',detail='failed',next_check='Investigate')):
            self.report['prerequisite']=prerequisite
            self.assertIsNotNone(progress_feedback(self.report,self.policy,self.evidence))
    def test_production_and_inspection_reports_are_accepted(self):
        for field,value in [('mode','production'),('mode','inspect'),('mode','unknown')]:
            policy=dict(self.policy);policy[field]=value
            self.assertIsNone(progress_feedback(self.report,policy,self.evidence))
    def test_no_failure_or_missing_evidence_does_not_trigger(self):
        self.assertIsNone(progress_feedback(self.report,self.policy,{}))
        self.evidence['gateway_startup']['result']['properties']['ActiveState']='active'
        self.assertIsNone(progress_feedback(self.report,self.policy,self.evidence))

class PromptSizeTests(unittest.TestCase):
    def test_issues_are_compacted_for_the_model(self):
        from operations_prompt import prompt_issues
        issues=[dict(key='service:a',status='open',description='a failed',history=[{'e':1}]*16,incarnation='x',sequence=9,last_attempt={'worker_status':'w'}),
                dict(key='service:b',status='solved',solved_at=99990,description='b'),
                dict(key='service:c',status='solved',solved_at=1,description='c'),
                dict(key='manual:d',status='solved',solved_at=1,description='focus')]
        out=prompt_issues(issues,'manual:d',now=100000)
        self.assertEqual([i['key'] for i in out],['service:a','service:b','manual:d'])
        self.assertNotIn('history',out[0]);self.assertNotIn('incarnation',out[0])
        self.assertEqual(out[1],{'key':'service:b','status':'solved'})
        self.assertEqual(out[0]['last_attempt'],{'worker_status':'w'})
    def test_issue_history_is_bounded(self):
        from operations_issues import event, observe, HISTORY_LIMIT
        item={'sequence':0}
        for n in range(HISTORY_LIMIT+50): event(item,'progress',n,{})
        self.assertEqual(len(item['history']),HISTORY_LIMIT)
        self.assertEqual(item['history'][-1]['event_id'],HISTORY_LIMIT+50)
        state={'issues':{'old':{'history':[{'event_id':n} for n in range(5000)],'status':'open'}}}
        observe(state,'service',{},now=1)
        self.assertEqual(len(state['issues']['old']['history']),HISTORY_LIMIT)


    def test_firewall_drift_report_asks_for_evidence_then_a_command(self):
        snapshot={'focus_issue_key':'deployment:firewall_ssh_guard_conflicts_with_config','issues':[]}
        report={'action':'report','reason':'No permitted way to change the firewall'}
        self.assertIn('diagnostic=firewall_config',progress_feedback(report,{'mode':'inspect'},{},snapshot))
        evidence={'firewall_config':{'result':{}}}
        self.assertIsNone(progress_feedback(report,{'mode':'inspect'},evidence,snapshot))
        feedback=progress_feedback(report,{'mode':'demo'},evidence,snapshot)
        self.assertIn('Propose the next step as a command now',feedback)
        self.assertIsNone(progress_feedback({'action':'command','argv':['/usr/bin/true']},{'mode':'demo'},evidence,snapshot))

if __name__ == '__main__':unittest.main()

class ManualInvestigationTest(unittest.TestCase):
    def test_verification_does_not_precede_investigation_even_in_inspection_mode(self):
        text=build_prompt({'mode':'inspect'},{},{},{},{},{})
        self.assertIn('required ONLY to mark a manual issue solved',text)
        self.assertIn('Read-only diagnostics remain permitted',text)
        report={'action':'report','reason':'Admin must verify before continuing'}
        snapshot={'focus_issue_key':'manual:abc','issues':[{'key':'manual:abc','description':'New SSH login bypasses gate'}]}
        feedback=progress_feedback(report,{'mode':'inspect'},{},snapshot)
        self.assertIn('diagnostic=ssh_access',feedback)
        self.assertIsNone(progress_feedback(report,{'mode':'inspect'},{'ssh_access':{'result':{}}},snapshot))

    def test_non_ssh_reports_are_not_forced_into_ssh_diagnostics(self):
        snapshot={'focus_issue_key':'manual:abc','issues':[{'key':'manual:abc','description':'Mail delivery failed'}]}
        self.assertIsNone(progress_feedback({'action':'report'},{'mode':'inspect'},{},snapshot))
