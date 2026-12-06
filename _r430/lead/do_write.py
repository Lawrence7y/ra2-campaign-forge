#!/usr/bin/env python3
"""R430 disciplined one-shot write: wx backup -> old sha/CR assert -> write -> readback."""
import os, hashlib, json, datetime
BASE = '/home/t628/projects/ra2-campaign-forge'; BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
D = os.path.join(BASE, 'lead/next_re_20261117_r14'); O = os.path.join(BASE, '_r430/lead')
TARGETS = {
    'R14': (os.path.join(D, 'R14_COMMON.md'), 1081),
    'LED': (os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md'), 337),
    'LOCK': (os.path.join(BASE, 'lead/LEAD_LOCK'), 137),
    'BOARD': (os.path.join(D, 'STATUS_BOARD.md'), 0),
    'ARCHIVE': (os.path.join(D, 'BOARD_ARCHIVE.md'), 2952),
    'GATE': (os.path.join(D, 'check_disc.py'), 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
meta = json.load(open(os.path.join(O, 'finalize.json')))
new = {k: open(os.path.join(O, 'final_' + k + '.bin'), 'rb').read() for k in TARGETS}
assert {k: sha(v) for k, v in new.items()} == meta['final_sha']
old = {}
for k, (p, cr) in TARGETS.items():
    b = open(p, 'rb').read()
    assert sha(b) == meta['old_sha'][k], (k, 'old sha')
    assert b.count(b'\r') == cr, (k, 'old CR')
    old[k] = b
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for k, (p, cr) in TARGETS.items():
    bp = os.path.join(BAK, '%s_R430_%s_%s.bak' % (STAMP, k, sha(old[k])[:12]))
    with open(bp, 'xb') as f: f.write(old[k])
    print('BACKUP', k, os.path.basename(bp))
for k, (p, cr) in TARGETS.items():
    b = new[k]; assert b.count(b'\r') == cr
    with open(p, 'wb') as f: f.write(b)
for k, (p, cr) in TARGETS.items():
    b = open(p, 'rb').read(); assert b == new[k]
    print('WRITE OK', k, 'sha', sha(b)[:16], 'CR', b.count(b'\r'), 'bytes', len(b))
print('ALL WRITES DONE')
