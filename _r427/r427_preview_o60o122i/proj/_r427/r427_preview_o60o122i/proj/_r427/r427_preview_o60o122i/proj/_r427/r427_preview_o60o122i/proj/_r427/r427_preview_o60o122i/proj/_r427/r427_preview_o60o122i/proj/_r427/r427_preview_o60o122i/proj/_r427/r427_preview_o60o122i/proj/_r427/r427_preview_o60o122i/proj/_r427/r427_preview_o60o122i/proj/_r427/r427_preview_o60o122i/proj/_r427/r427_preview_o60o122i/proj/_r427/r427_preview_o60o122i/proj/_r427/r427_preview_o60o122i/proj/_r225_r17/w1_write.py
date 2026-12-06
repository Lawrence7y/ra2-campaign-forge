#!/usr/bin/env python3
"""R225 W1: four-piece write with wx-exclusive backups, old sha256 + CR assertions,
single-shot write, read-back verification."""
import os, hashlib, sys
ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
TARGETS = {
    'R14': (TIER + '/R14_COMMON.md', 1081),
    'GOAL': (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK': (ROOT + '/lead/LEAD_LOCK', 137),
    'BOARD': (TIER + '/STATUS_BOARD.md', 0),
}
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

def sha(b): return hashlib.sha256(b).hexdigest()

# --- pre-state assertions ---
pre = {}
for k, (p, cr) in TARGETS.items():
    b = open(p, 'rb').read()
    pre[k] = (len(b), sha(b), b.count(b'\r'), b.count(b'\n'))
    ck('PRE %s CR==%d' % (k, cr), b.count(b'\r') == cr, b.count(b'\r'))
    print('     %s bytes=%d sha=%s lines=%d' % (k, len(b), sha(b)[:16], b.count(b'\n')))

# --- exclusive backups ---
for k, (p, cr) in TARGETS.items():
    dst = '%s/%s.before_r225_%s.bak' % (BASE, os.path.basename(p), k)
    with open(dst, 'xb') as f:
        f.write(open(p, 'rb').read())
    ck('BAK %s wx-created' % k, os.path.exists(dst), dst)

import json
print(json.dumps({k: {'bytes': v[0], 'sha': v[1], 'cr': v[2], 'lines': v[3]} for k, v in pre.items()}, indent=1))
print('\nPRE-FAILS:', fails if fails else 'none')
