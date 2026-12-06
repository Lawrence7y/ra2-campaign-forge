#!/usr/bin/env python3
"""R481 C16 corrective repin: floor768 1733 -> measured 1732 (1B drift since R480)."""
from pathlib import Path
import ast, hashlib, difflib
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
P = ROOT/'lead/next_re_20261117_r14/check_disc.py'
R14 = ROOT/'lead/next_re_20261117_r14/R14_COMMON.md'
BAK = ROOT/'R17_LEAD_BASELINE/r481_c16_fix768_check_disc.py.bak'

def norm(d): return hashlib.sha256('\n'.join('%d:%d'%(k,d[k]) for k in sorted(d)).encode()).hexdigest()
def parse(src):
    t=ast.parse(src); f=p=None
    for n in t.body:
        if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name):
            if n.targets[0].id=='C16_FLOORS': f=ast.literal_eval(n.value)
            if n.targets[0].id=='C16_FLOORS_SHA256': p=ast.literal_eval(n.value)
    return f,p
src=P.read_text(); floors,pin=parse(src)
assert norm(floors)==pin, ('pin mismatch',norm(floors),pin)
assert floors[768]==1733, floors.get(768)
# measure actual section 2.768 with the same algorithm as check_disc
import re
cur=None;buf=[];secs={}
for l in R14.read_text(errors='replace').split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: secs[cur]=len('\n'.join(buf).encode())
        cur=int(m.group(1));buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs[cur]=len('\n'.join(buf).encode())
actual=secs[768]
assert actual==1732, ('unexpected actual',actual)
new=dict(floors); new[768]=actual
newsha=norm(new)
src2=src.replace('    768: 1733,\n','    768: 1732,\n',1)
assert src2!=src
src2=src2.replace("C16_FLOORS_SHA256 = '%s'"%pin,"C16_FLOORS_SHA256 = '%s'"%newsha,1)
a=src.split('\n');b=src2.split('\n')
ops=[o for o in difflib.ndiff(a,b) if o[0] in '+-']
assert len(ops)==4, ops
with BAK.open('xb') as f: f.write(src.encode())
with P.open('wb') as f: f.write(src2.encode())
f2,p2=parse(P.read_text())
assert f2==new and p2==newsha and norm(f2)==p2
print('C16 fix768 OK: 1733 -> %d, pin %s -> %s'%(actual,pin[:16],newsha))
print('newsha',newsha)
