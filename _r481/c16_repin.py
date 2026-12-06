#!/usr/bin/env python3
"""R481 C16 repin: read old floors/pin (old norm sha must match), add floor 769, repin sha."""
from pathlib import Path
import ast, hashlib, re, sys, difflib

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
P = ROOT/'lead/next_re_20261117_r14/check_disc.py'
R14 = ROOT/'lead/next_re_20261117_r14/R14_COMMON.md'
BAK = ROOT/'R17_LEAD_BASELINE/r481_c16_check_disc.py.bak'
SEC = 769

def norm_sha(d):
    return hashlib.sha256('\n'.join('%d:%d'%(k,d[k]) for k in sorted(d)).encode()).hexdigest()

def parse(src):
    tree = ast.parse(src); floors = pin = None
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            if n.targets[0].id == 'C16_FLOORS': floors = ast.literal_eval(n.value)
            if n.targets[0].id == 'C16_FLOORS_SHA256': pin = ast.literal_eval(n.value)
    assert floors is not None and pin is not None
    return floors, pin

src = P.read_text()
floors, pin = parse(src)
assert norm_sha(floors) == pin, ('old pin mismatch', norm_sha(floors), pin)
assert SEC not in floors, ('section already repinned', SEC)
assert 768 in floors

# Reproduce check_disc.py C16b section byte-length algorithm.
lines = R14.read_text(errors='replace').split('\n')
cur = None; buf = []; secs = {}
for l in lines:
    m = re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: secs[cur] = len('\n'.join(buf).encode())
        cur = int(m.group(1)); buf = [l]
    elif cur is not None:
        buf.append(l)
if cur is not None: secs[cur] = len('\n'.join(buf).encode())
floor = secs.get(SEC)
assert floor is not None and floor > 0, ('section missing', SEC, floor)

new = dict(floors); new[SEC] = floor
newsha = norm_sha(new)
assert newsha != pin

pat = '    768: %d,\n' % floors[768]
assert src.count(pat) == 1, ('anchor 768 row not unique', src.count(pat))
src2 = src.replace(pat, pat + '    %d: %d,\n' % (SEC, floor), 1)
pat2 = "C16_FLOORS_SHA256 = '%s'" % pin
assert src2.count(pat2) == 1
src2 = src2.replace(pat2, "C16_FLOORS_SHA256 = '%s'" % newsha, 1)
a = src.split('\n'); b = src2.split('\n')
ops = [o for o in difflib.ndiff(a, b) if o[0] in '+-']
assert len(ops) == 3, ops  # insert floor row + remove old pin + add new pin
assert sum(1 for o in ops if o.startswith('+ ') and '%d:'%SEC in o) == 1, ops
assert sum(1 for o in ops if o.startswith('- C16_FLOORS_SHA256')) == 1, ops

with BAK.open('xb') as f: f.write(src.encode())
with P.open('wb') as f: f.write(src2.encode())
f2, p2 = parse(P.read_text())
assert f2 == new and p2 == newsha and norm_sha(f2) == p2
print('C16 repin OK: floor%d=%d sha %s -> %s' % (SEC, floor, pin, newsha))
print('newsha', newsha)
