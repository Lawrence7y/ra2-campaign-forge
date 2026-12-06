#!/usr/bin/env python3
"""R441 C16 floor 729 re-pin only; completes write aborted by known CHECKDISC orig-key KeyError."""
import hashlib, os, re
from datetime import datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
B=ROOT/'lead/next_re_20261117_r14'
cp=B/'check_disc.py'; cdata=cp.read_bytes()
def sha(b):return hashlib.sha256(b).hexdigest()
bk=ROOT/'R17_LEAD_BASELINE'/f'{datetime.now().strftime("%Y%m%dT%H%M%S")}_R441_CHECKDISC_ONLY_{sha(cdata)[:12]}.bak'
with open(bk,'xb') as f:f.write(cdata)
assert bk.read_bytes()==cdata
print('BACKUP',bk.name)
ctext=cdata.decode('utf8')
old='    728: 1580,\n}'; new='    728: 1580,\n    729: 2077,\n}'
assert old in ctext and '    729:' not in ctext
ctext=ctext.replace(old,new,1)
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',ctext,re.S)
floors={int(a):int(b) for a,b in re.findall(r'(\d+):\s*(\d+),',m.group(1))}
assert floors.get(729)==2077 and len(floors)==716
norm='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
ns=sha(norm.encode('utf8'))
pat=re.compile(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'")
assert len(pat.findall(ctext))==1
ctext=pat.sub("C16_FLOORS_SHA256 = '"+ns+"'",ctext,count=1)
data=ctext.encode('utf8')
assert data.count(b'\r')==cdata.count(b'\r')
tmp=cp.with_suffix('.py.r441c16tmp')
with tmp.open('wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
os.replace(tmp,cp)
rb=cp.read_bytes();assert rb==data and sha(rb)==sha(data)
print('WRITE OK CHECKDISC floors',len(floors),'sha',ns,'bytes',len(rb))