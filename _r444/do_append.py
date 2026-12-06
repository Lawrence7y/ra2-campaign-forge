#!/usr/bin/env python3
"""R444 four-piece append + C16 floor 732 re-pin. wx unique backup, sha/CR assertion, atomic write, readback."""
import hashlib, os, re, sys
from datetime import datetime
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
B=ROOT/'lead/next_re_20261117_r14'
R=ROOT/'_r444'
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

JOBS=[
    ('R14',   B/'R14_COMMON.md',                          1081, 22081, R/'section_2.732.md', True),
    ('LEDGER',ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',  337, 53759, R/'section_ledger.md', True),
    ('LOCK',  ROOT/'lead/LEAD_LOCK',                       137, 13631, R/'section_lock.md', True),
    ('BOARD', B/'STATUS_BOARD.md',                           0,   254, R/'section_board.md', True),
]
for tag,path,ecr,elf,sec,lead_nl in JOBS:
    old=path.read_bytes()
    assert cr(old)==ecr, (tag,'old CR',cr(old),ecr)
    assert old.count(b'\n')==elf, (tag,'old LF',old.count(b'\n'),elf)
    body=sec.read_bytes()
    assert cr(body)==0, (tag,'section CR',cr(body))
    assert body.endswith(b'\n')
    add=(b'\n' if lead_nl else b'')+body
    new=old+add
    assert cr(new)==ecr, (tag,'new CR',cr(new))
    assert new.count(b'\n')==elf+add.count(b'\n'), (tag,'new LF')
    bk=ROOT/'R17_LEAD_BASELINE'/f'{datetime.now().strftime("%Y%m%dT%H%M%S.%f")}_R444_{tag}_{sha(old)[:12]}.bak'
    with open(bk,'xb') as f: f.write(old); f.flush(); os.fsync(f.fileno())
    assert bk.read_bytes()==old, (tag,'backup mismatch')
    tmp=path.with_suffix(path.suffix+'.r444tmp')
    with tmp.open('wb') as f: f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,path)
    rb=path.read_bytes()
    assert rb==new and sha(rb)==sha(new), (tag,'readback mismatch')
    print('WRITE_OK',tag,'backup',bk.name,'oldsha',sha(old)[:16],'newsha',sha(rb)[:16],
          'cr',cr(rb),'lf',rb.count(b'\n'))

# C16 floor 732 re-pin (explicit; no auto-derivation, no gate relaxation)
cp=B/'check_disc.py'; cdata=cp.read_bytes(); ctext=cdata.decode('utf8')
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',ctext,re.S)
assert m, 'C16_FLOORS dict not found'
floors={int(a):int(b) for a,b in re.findall(r'(\d+):\s*(\d+),',m.group(1))}
assert max(floors)==731 and 732 not in floors, ('bad floor state',max(floors))
# measure section 2.732 by same rule as check_disc.py
body=(R/'section_2.732.md').read_bytes().decode('utf8')
sec732=len(body.encode('utf8'))
assert sec732>0
floors[732]=sec732
norm='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
ns=sha(norm.encode('utf8'))
bk=ROOT/'R17_LEAD_BASELINE'/f'{datetime.now().strftime("%Y%m%dT%H%M%S.%f")}_R444_CHECKDISC_{sha(cdata)[:12]}.bak'
with open(bk,'xb') as f:f.write(cdata);f.flush();os.fsync(f.fileno())
assert bk.read_bytes()==cdata
old_anchor=f'    731: {floors[731]},\n}}'
new_anchor=f'    731: {floors[731]},\n    732: {sec732},\n}}'
assert old_anchor in ctext, 'floor insertion anchor missing'
ctext=ctext.replace(old_anchor,new_anchor,1)
pat=re.compile(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'")
assert len(pat.findall(ctext))==1, 'sha pin anchor not unique'
ctext=pat.sub("C16_FLOORS_SHA256 = '"+ns+"'",ctext,count=1)
ndata=ctext.encode('utf8')
assert cr(ndata)==cr(cdata),'CR changed'
tmp=cp.with_suffix('.py.r444c16tmp')
with tmp.open('wb') as f:f.write(ndata);f.flush();os.fsync(f.fileno())
os.replace(tmp,cp)
rb=cp.read_bytes();assert rb==ndata and sha(rb)==sha(ndata)
print('C16_REPIN_OK floor732=',sec732,'sha=',ns,'oldsha=',sha(cdata)[:16],'newsha=',sha(rb)[:16])
print('ALL_R444_WRITES_OK')
