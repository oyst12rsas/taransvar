"""Explicit direct OpenAI transport with strict output schema; never dispatches actions."""
import json
import sys
import urllib.request
from operations_request_trace import new_request_trace

OPENAI_CHAT_URL = "https://api.openai.com/v1/chat/completions"


def decision_schema(diagnostics=None, procedures=None, tools=None):
    def obj(properties):
        return dict(type='object',properties=properties,required=list(properties),additionalProperties=False)
    string={'type':'string'}
    state=obj(dict(goal=string,verified={'type':'array','items':string},
        pending={'type':'array','items':string},blockers={'type':'array','items':string},next_check=string))
    prerequisite=obj(dict(kind={'type':'string','enum':['quiet_time','owner_input','unsupported_capability']},
        detail=string,next_check=string))
    nullable=lambda schema: {'anyOf':[schema,{'type':'null'}]}
    schema = obj(dict(action={'type':'string','enum':['report','diagnostic','procedure','command','resource','reboot','tool']},
        reason=string,task_state=state,tool=nullable(string),argv=nullable({'type':'array','items':string}),
        expected_result=nullable(string),recovery_plan=nullable(string),diagnostic=nullable(string),
        procedure=nullable(string),operation=nullable(string),target=nullable(string),
        prerequisite=nullable(prerequisite)))
    for action, choices in (('diagnostic', diagnostics), ('procedure', procedures), ('tool', tools)):
        if choices is not None:
            if choices:
                schema['properties'][action] = nullable({'type':'string','enum':list(choices)})
            else:
                schema['properties']['action']['enum'].remove(action)
                schema['properties'][action] = {'type':'null'}
    return schema


APPROVAL_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['verdict', 'reason'],
                   'properties': {'verdict': {'type': 'string', 'enum': ['run', 'no']},
                                  'reason': {'type': 'string'}}}


def direct_payload(policy,prompt,schema=None,schema_name='tarasec_operations_decision',trace=None):
    name=policy.get('openai_model')
    if not isinstance(name,str) or not name.strip():
        raise ValueError('Configure the direct OpenAI model name')
    payload = {'model':name,'messages':[{'role':'user','content':prompt}],
        'response_format':{'type':'json_schema','json_schema':{
            'name':schema_name,'strict':True,'schema':schema or decision_schema(policy.get('_remaining_diagnostics'), policy.get('_eligible_procedures'), policy.get('_available_tools'))}}}
    trace = trace or new_request_trace()
    payload['metadata'] = {
        'request_id': str(trace['request_id']),
        'source_ip': str(trace.get('source_ip') or 'unknown'),
    }

    effort = policy.get('reasoning_effort', 'low' if name == 'gpt-5-mini' else None)
    if effort is not None:
        if effort not in ('low', 'medium', 'high'):
            raise ValueError('Invalid reasoning effort')
        payload['reasoning_effort'] = effort
    return payload

def parse_direct_response(body):
    content=json.loads(body)
    choice=content['choices'][0]
    if choice.get('finish_reason')!='stop' or choice['message'].get('refusal'):
        raise ValueError('Direct model response refused or incomplete')
    decision=json.loads(choice['message']['content'])
    if not isinstance(decision,dict):raise ValueError('Model must return one JSON decision')
    return {key:value for key,value in decision.items() if value is not None}


def direct_model(policy,prompt,trusted,schema=None,schema_name='tarasec_operations_decision',trace=None):
    own_trace = trace is None
    trace = trace or new_request_trace()
    payload=direct_payload(policy,prompt,schema,schema_name,trace)
    key=trusted(policy['openai_key_file']).read_text().strip()
    if not key:raise ValueError('Direct OpenAI key is empty')
    request=urllib.request.Request(OPENAI_CHAT_URL,
        data=json.dumps(payload).encode(),headers={'Content-Type':'application/json',
            'Authorization':'Bearer '+key,'X-Client-Request-Id':trace['request_id']})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    if own_trace:
        print(json.dumps({'event':'model_request_start','provider':'openai',**trace}),file=sys.stderr,flush=True)
    try:
        with urllib.request.build_opener(NoRedirect).open(request,timeout=max(30, min(180, int(policy.get("model_timeout_seconds", 180))))) as response:
            body=response.read(256001)
            trace['provider_request_id']=response.headers.get('x-request-id')
        if len(body)>256000:raise ValueError('Model response too large')
        decision=parse_direct_response(body)
        if own_trace:
            print(json.dumps({'event':'model_request_complete','provider':'openai',**trace}),file=sys.stderr,flush=True)
        return decision
    except Exception as error:
        if own_trace:
            print(json.dumps({'event':'model_request_failed','provider':'openai',**trace,
                              'error_type':type(error).__name__}),file=sys.stderr,flush=True)
        raise
