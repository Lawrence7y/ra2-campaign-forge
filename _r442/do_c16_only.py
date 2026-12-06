#!/usr/bin/env python3
"""R442 C16 floor 730 re-pin only. wx unique backup, sha/CR assertion, atomic write, readback."""
import hashlib, os, re, sys
from datetime import datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
B=ROOT/'lead/next_re_20261117_r14'
cp=B/'check_disc.py'; cdata=cp.read_bytes()
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
NEW_FLOOR_NO = int(sys.argv[1])
NEW_FLOOR_VAL = int(sys.argv[2])
EXPECT_LAST = NEW_FLOOR_NO - 1
ctext=cdata.decode('utf8')
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',ctext,re.S)
assert m, 'C16_FLOORS dict not found'
floors={int(a):int(b) for a,b in re.findall(r'(\d+):\s*(\d+),',m.group(1))}
assert EXPECT_LAST in floors, 'expected last floor missing'
assert NEW_FLOOR_NO not in floors, 'new floor already present'
assert max(floors)==EXPECT_LAST, ('max floor key mismatch',max(floors),EXPECT_LAST)
# backup with wx unique name
bk=ROOT/'R17_LEAD_BASELINE'/f'{datetime.now().strftime("%Y%m%dT%H%M%S")}_R442_CHECKDISC_ONLY_{sha(cdata)[:12]}.bak'
with open(bk,'xb') as f:f.write(cdata)
assert bk.read_bytes()==cdata
print('BACKUP',bk.name,'oldsha',sha(cdata)[:16],'oldcr',cr(cdata))
old_anchor=f'    {EXPECT_LAST}: {floors[EXPECT_LAST]},\n}}'
new_anchor=f'    {EXPECT_LAST}: {floors[EXPECT_LAST]},\n    {NEW_FLOOR_NO}: {NEW_FLOOR_VAL},\n}}'
assert old_anchor in ctext, 'floor insertion anchor missing'
ctext=ctext.replace(old_anchor,new_anchor,1)
floors[NEW_FLOOR_NO]=NEW_FLOOR_VAL
norm='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
ns=sha(norm.encode('utf8'))
pat=re.compile(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'")
assert len(pat.findall(ctext))==1, 'sha pin anchor not unique'
ctext=pat.sub("C16_FLOORS_SHA256 = '"+ns+"'",ctext,count=1)
data=ctext.encode('utf8')
assert cr(data)==cr(cdata), 'CR changed'
tmp=cp.with_suffix('.py.r442c16tmp')
with tmp.open('wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
os.replace(tmp,cp)
rb=cp.read_bytes();assert rb==data and sha(rb)==sha(data)
print('WRITE OK floors',len(floors),'sha',ns,'bytes',len(rb),'cr',cr(rb))
