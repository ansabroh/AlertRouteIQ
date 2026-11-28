"""Prepare Studio calls only. Never signs, deploys, fetches or submits."""
import argparse
import hashlib
import json
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--policy',required=True);p.add_argument('--bundle',required=True)
p.add_argument('--start',type=int,required=True);p.add_argument('--end',type=int,required=True)
p.add_argument('--output',required=True)
a=p.parse_args()
canon=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)
policy=json.loads(Path(a.policy).read_text());raw=Path(a.bundle).read_text();b=json.loads(raw)
assert a.start < a.end <= a.start+86400
h=hashlib.sha256(raw.encode()).hexdigest();pid=hashlib.sha256(canon(policy).encode()).hexdigest();cid=b['case_id']
calls=[{'method':'lock_policy','args':[canon(policy)]},{'method':'open_case','args':[cid,pid,a.start,a.end]},{'method':'submit_evidence','args':[cid,raw,h,len(raw.encode())]},{'method':'attest_evidence','args':[cid,h]},{'method':'assess','args':[cid]},{'method':'challenge','args':[cid,'Recheck delivery evidence, human acknowledgement and escalation ownership.']},{'method':'assess','args':[cid]}]
Path(a.output).write_text(json.dumps(calls,indent=2)+'\n')
print('Prepared seven calls. Open the case before observing; submit after the complete window ends.')
