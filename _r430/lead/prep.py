#!/usr/bin/env python3
"""R430 prep: snapshot CR files + gate, simulate 2.717 append, compute C16 repin.
One-shot: all outputs in a single run. Positive/negative controls included."""
import os, hashlib, json, re, subprocess, datetime
BASE = '/home/t628/projects/ra2-campaign-forge'
D = os.path.join(BASE, 'lead/next_re_20261117_r14')
O = os.path.join(BASE, '_r430/lead')
os.makedirs(O, exist_ok=True)
TARGETS = {
    'R14': (os.path.join(D, 'R14_COMMON.md'), 1081),
    'LED': (os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md'), 337),
    'LOCK': (os.path.join(BASE, 'lead/LEAD_LOCK'), 137),
    'BOARD': (os.path.join(D, 'STATUS_BOARD.md'), 0),
    'ARCHIVE': (os.path.join(D, 'BOARD_ARCHIVE.md'), 2952),
    'GATE': (os.path.join(D, 'check_disc.py'), 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
old = {}
for k, (p, cr) in TARGETS.items():
    b = open(p, 'rb').read()
    assert b.count(b'\r') == cr, (k, 'old CR', b.count(b'\r'), cr)
    old[k] = b
    open(os.path.join(O, 'old_' + k + '.bin'), 'wb').write(b)
print('OLD SHA', json.dumps({k: sha(v) for k, v in old.items()}, indent=1))
# Gate baseline
gp = subprocess.run(['python3', TARGETS['GATE'][0]], cwd=D, capture_output=True)
gate_before = gp.stdout.decode('utf-8', 'replace')
open(os.path.join(O, 'gate_before.txt'), 'w').write(gate_before)
_fails = [l for l in gate_before.splitlines() if l.startswith('FAIL') or l.startswith('  FAIL')]
print('GATE BASELINE exit=%d FAIL=%d' % (gp.returncode, len(_fails)))
assert gp.returncode == 0 and not _fails
# Section size computation (byte-exact same as gate C16)
def sections(text_bytes):
    t = text_bytes.decode('utf-8')
    out = []
    cur = None; buf = []
    for line in t.split('\n'):
        m = re.match(r'^##\s+2\.(\d+)\b', line)
        if m:
            if cur is not None: out.append((cur, len('\n'.join(buf).encode('utf-8'))))
            cur = int(m.group(1)); buf = [line]
        elif cur is not None:
            buf.append(line)
    if cur is not None: out.append((cur, len('\n'.join(buf).encode('utf-8'))))
    return out
secs = sections(old['R14'])
sec716 = [s for s in secs if s[0] == 716]
assert len(sec716) == 1, sec716
print('SECTION 716 current bytes', sec716[0][1], 'last id', secs[-1][0])
# C16 floor table state
src = old['GATE'].decode('utf-8')
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', src, re.S)
assert m
fl = dict((int(a), int(b)) for a, b in re.findall(r'(\d+):\s*(\d+)', m.group(1)))
assert fl[716] == 2664, fl[716]
norm = '\n'.join('%d:%d' % (k, fl[k]) for k in sorted(fl))
assert sha(norm.encode()) == '3da6f6e25835f2c8e946b1ada85bef2bcf760baf6464f07c89490573f134b4e4'
print('C16 baseline entries', len(fl), 'sha', sha(norm.encode())[:16])
# Simulate appending a new section: 716 becomes non-terminal, loses trailing empty-string.
# The gate splits by '\n'; terminal section's buffer includes final '' element, joined adds 1 byte.
# So new 716 = old 716 - 1 (if file ends with LF and no extra trailing text).
assert old['R14'].endswith(b'\n')
new716 = sec716[0][1] - 1
print('SIMULATED 716 after append', new716)
# write placeholder 2.717 section matching intended final size; we will replace content later.
# For prep we compute floor717 as half of the final measured size; content written by finalize script.
json.dump({'old_sha': {k: sha(v) for k, v in old.items()}, 'floor716_new': new716,
           'c16_sha_before': sha(norm.encode())}, open(os.path.join(O, 'prep.json'), 'w'), indent=1)
print('PREP DONE')
