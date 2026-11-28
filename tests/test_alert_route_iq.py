import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parents[1]
NOW=1795600000
canon=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)
digest=lambda x:hashlib.sha256(canon(x).encode()).hexdigest()
def fixture(n):return json.loads((ROOT/'fixtures'/f'{n}.json').read_text())
def warp(vm,t):
 iso=datetime.fromtimestamp(t,timezone.utc).isoformat();vm.warp(iso)
 from genlayer import gl
 gl.message_raw['datetime']=iso
@pytest.fixture
def setup(direct_vm,direct_deploy,direct_owner):
 p=fixture('policy');a='0x'+direct_owner.hex()
 for k in ['operator','attestor','reviewer']:p[k]=a
 direct_vm.warp(datetime.fromtimestamp(NOW,timezone.utc).isoformat());direct_vm.check_pickling=True
 c=direct_deploy(str(ROOT/'contracts/alert_route_iq.py'),sdk_version='v0.2.16')
 remock(direct_vm)
 return direct_vm,c,p,fixture('bundle')
def remock(vm,review=None,grounded=True):
 vm.clear_mocks();vm.mock_llm('^ALERTROUTEIQ_REVIEW:', review if isinstance(review,str) else canon(review or fixture('review.mock')))
 vm.mock_llm('^ALERTROUTEIQ_GROUNDING:',canon({'grounded':grounded}))
def opened(s,end=NOW+60):
 vm,c,p,b=s;c.lock_policy(canon(p));c.open_case('checkout-1',digest(p),NOW,end)
def submitted(s,attest=True):
 vm,c,p,b=s;warp(vm,NOW+100);raw=canon(b);h=hashlib.sha256(raw.encode()).hexdigest()
 c.submit_evidence('checkout-1',raw,h,len(raw.encode()))
 if attest:c.attest_evidence('checkout-1',h)
def assess(s,attest=True):
 opened(s);submitted(s,attest);return json.loads(s[1].assess('checkout-1'))['data']['result']
def test_lifecycle_and_real_independent_validator(setup):
 assert assess(setup)['outcome']=='COMPLIANT'
 vm,c,*_=setup;assert vm.run_validator() is True
 assert json.loads(c.effective_result('checkout-1'))['outcome']=='COMPLIANT'
 prev='0'*64
 for i in range(1,json.loads(c.get_status())['events']+1):
  e=json.loads(c.get_event(i));h=e.pop('event_hash');assert digest(e)==h and e['previous_hash']==prev;prev=h
 assert prev==json.loads(c.get_status())['head']
@pytest.mark.parametrize('case,reason', [('late_detect','detection_deadline'),('wrong_severity','severity_mismatch'),('wrong_target','wrong_route'),('not_delivered','missing_or_late_route'),('late_page','missing_or_late_route'),('late_escalation','missing_or_late_route:1'),('early_escalation','notification_sequence'),('fake_ack','unlinked_ack'),('late_ack','response_deadline'),('missing_ack','response_deadline'),('missing_escalation','missing_or_late_route:1'),('skipped_step','escalation_sequence')])
def test_operational_violations(setup,case,reason):
 b=setup[3]
 if case=='late_detect':b['alert']['at']=NOW+6
 if case=='wrong_severity':b['alert']['severity']='SEV1'
 if case=='wrong_target':b['notifications'][0]['recipient']='other'
 if case=='not_delivered':b['notifications'][0]['delivered']=False
 if case=='late_page':b['notifications'][0]['at']=NOW+6
 if case=='late_escalation':b['notifications'][1]['at']=NOW+26;b['ack']['at']=NOW+27
 if case=='early_escalation':b['notifications'][1]['at']=NOW+19
 if case=='fake_ack':b['ack']['notification_id']='unknown'
 if case=='late_ack':b['ack']['at']=NOW+46
 if case=='missing_ack':b['ack'].update(at=0,recipient='',notification_id='')
 if case=='missing_escalation':b['notifications']=b['notifications'][:1]
 if case=='skipped_step':b['notifications']=b['notifications'][1:]
 r=assess(setup);assert r['outcome']=='VIOLATION';assert any(reason in v for v in r['violations'])
def test_early_ack_suppresses_escalation(setup):
 b=setup[3];b['notifications']=b['notifications'][:1];b['ack'].update(at=NOW+20,recipient='checkout_oncall',notification_id='page-1')
 assert assess(setup)['outcome']=='COMPLIANT'
def test_exact_deadline_inclusive(setup):
 b=setup[3];b['alert']['at']=NOW+5;b['notifications'][0]['at']=NOW+5;b['notifications'][1]['at']=NOW+25;b['ack']['at']=NOW+45
 assert assess(setup)['outcome']=='COMPLIANT'
def test_threshold_equality(setup):
 for s in setup[3]['samples']:s['value']=500
 assert assess(setup)['severity']=='SEV2'
def test_highest_severity_cannot_be_downgraded(setup):
 setup[3]['samples'][2]['value']=1000
 assert 'severity_mismatch' in assess(setup)['violations']
@pytest.mark.parametrize('mutation',['incomplete','gap','missing_start','missing_end','no_trigger'])
def test_global_insufficiency(setup,mutation):
 b=setup[3]
 if mutation=='incomplete':b['complete']=False
 if mutation=='gap':b['samples'].pop(1)
 if mutation=='missing_start':b['samples'].pop(0)
 if mutation=='missing_end':b['samples'].pop()
 if mutation=='no_trigger':
  for s in b['samples']:s['value']=0
 assert assess(setup)['outcome']=='INCONCLUSIVE'
def test_unattested_never_confirms_violation(setup):
 setup[3]['alert']['severity']='SEV1';assert assess(setup,False)['outcome']=='INCONCLUSIVE'
def test_partial_semantic_support(setup):
 review=fixture('review.mock');review['response']={'status':'UNKNOWN','quote':''};remock(setup[0],review)
 assert assess(setup)['outcome']=='PARTIAL'
def test_semantic_contradiction(setup):
 review=fixture('review.mock');review['response']['status']='CONTRADICTED';remock(setup[0],review)
 assert 'semantic:response' in assess(setup)['violations']
@pytest.mark.parametrize('bad',['{}','not json','{"detection":{"status":"SUPPORTED","quote":"fabricated"}}'])
def test_bad_model_fails_closed(setup,bad):
 remock(setup[0],bad);assert assess(setup)['outcome']=='INCONCLUSIVE'
def test_validator_rejects_unsupported_grounding(setup):
 remock(setup[0],grounded=False);assess(setup);assert setup[0].run_validator() is False

def test_validator_rejects_independent_disagreement(setup):
 assess(setup);review=fixture('review.mock');review['routing']={'status':'UNKNOWN','quote':''};remock(setup[0],review)
 assert setup[0].run_validator() is False
@pytest.mark.parametrize('case',['scope','bool_sample','negative_time','extra','duplicate_notification','reverse_samples','future','wrong_unit','wrong_commit','nan','duplicate_key'])
def test_malformed_inputs(setup,case):
 b=setup[3]
 if case=='scope':b['service']='other'
 if case=='bool_sample':b['samples'][0]['value']=True
 if case=='negative_time':b['ack']['at']=-1
 if case=='extra':b['foo']='x'
 if case=='duplicate_notification':b['notifications'][1]['id']='page-1'
 if case=='reverse_samples':b['samples'].reverse()
 if case=='future':b['notifications'][1]['at']=NOW+61
 if case=='wrong_unit':b['unit']='percent'
 if case=='wrong_commit':b['config_commit']='b'*40
 if case=='nan':b['samples'][0]['value']=float('nan')
 opened(setup);warp(setup[0],NOW+100);raw=canon(b)
 if case=='duplicate_key':raw=raw[:-1]+',"complete":true}'
 with pytest.raises(Exception):setup[1].submit_evidence('checkout-1',raw,hashlib.sha256(raw.encode()).hexdigest(),len(raw.encode()))
@pytest.mark.parametrize('case',['duplicate_severity','threshold_order','zero_account','separation','route_order','bool_threshold'])
def test_bad_policy(setup,case):
 p=setup[2]
 if case=='duplicate_severity':p['severities'][1]['id']='SEV2'
 if case=='threshold_order':p['severities'][1]['threshold']=1
 if case=='zero_account':p['attestor']='0x'+'0'*40
 if case=='separation':p['separate_duties']=True
 if case=='route_order':p['severities'][0]['routes'][1]['after_seconds']=0
 if case=='bool_threshold':p['severities'][0]['threshold']=True
 with pytest.raises(Exception):setup[1].lock_policy(canon(p))
def test_hash_and_bytes(setup):
 opened(setup);warp(setup[0],NOW+100);raw=canon(setup[3]);h=hashlib.sha256(raw.encode()).hexdigest()
 for bad,n in [('0'*64,len(raw)),(h,1),(h,True)]:
  with pytest.raises(Exception):setup[1].submit_evidence('checkout-1',raw,bad,n)
def test_window_precommit_and_time(setup):
 vm,c,p,b=setup;c.lock_policy(canon(p))
 for start,end in [(NOW-1,NOW+60),(NOW,NOW),(NOW,NOW+86401)]:
  with pytest.raises(Exception):c.open_case('checkout-1',digest(p),start,end)
 c.open_case('checkout-1',digest(p),NOW,NOW+60);raw=canon(b)
 with pytest.raises(Exception):c.submit_evidence('checkout-1',raw,hashlib.sha256(raw.encode()).hexdigest(),len(raw))
def test_sealed_evidence_and_bounded_challenge(setup):
 assess(setup);vm,c,p,b=setup;first=c.get_receipt('checkout-1',1)
 with pytest.raises(Exception):submitted(setup)
 with pytest.raises(Exception):c.assess('checkout-1')
 c.challenge('checkout-1','Recheck whether acknowledgements represent actual human responses.')
 assert json.loads(c.effective_result('checkout-1'))['outcome']=='INCONCLUSIVE'
 with pytest.raises(Exception):c.challenge('checkout-1','again')
 c.assess('checkout-1');assert c.get_receipt('checkout-1',1)==first
 with pytest.raises(Exception):c.assess('checkout-1')
def test_known_violation_retained_during_challenge(setup):
 setup[3]['alert']['severity']='SEV1';assess(setup);setup[1].challenge('checkout-1','Recheck severity.')
 assert json.loads(setup[1].effective_result('checkout-1'))['outcome']=='VIOLATION'
def test_bad_attestation_cannot_be_replaced(setup):
 opened(setup);submitted(setup,False);c=setup[1]
 with pytest.raises(Exception):c.attest_evidence('checkout-1','f'*64)
 h=json.loads(c.get_case('checkout-1'))['evidence']['sha256'];c.attest_evidence('checkout-1',h)
 with pytest.raises(Exception):c.attest_evidence('checkout-1',h)
def test_pending_deadlines_are_unknown_not_violations(setup):
 b=setup[3];b['samples']=b['samples'][:2];b['notifications']=b['notifications'][:1];b['ack'].update(at=0,recipient='',notification_id='')
 opened(setup,NOW+10);submitted(setup)
 r=json.loads(setup[1].assess('checkout-1'))['data']['result'];assert r['outcome']=='INCONCLUSIVE';assert not r['violations']
def test_unauthorized_roles(setup,direct_vm,direct_alice):
 opened(setup);direct_vm.sender=direct_alice
 with pytest.raises(Exception):submitted(setup)
