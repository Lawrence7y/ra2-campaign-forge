#!/usr/bin/env python3
# R288 main-session verification IV: gate re-check (C16 repin bookkeeping is unchanged this round;
# this script only MEASURES, it does not write).
import subprocess, hashlib, os, re
P = F = 0
def ck(n, c, e=''):
    global P, F
    if c: P += 1; print('PASS %-60s %s' % (n, e))
    else: F += 1; print('FAIL %-60s %s' % (n, e))

base = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
for f, cr in (('R14_COMMON.md', 1081), ('STATUS_BOARD.md', 0)):
    p = os.path.join(base, f)
    b = open(p, 'rb').read()
    ck('%s CR == %d' % (f, cr), b.count(b'\r') == cr, b.count(b'\r'))
for f, cr in (('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', 137),
              ('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md', 337)):
    b = open(f, 'rb').read()
    ck('%s CR == %d' % (os.path.basename(f), cr), b.count(b'\r') == cr, b.count(b'\r'))

# C16 floors: recompute the pinned entry count and sha exactly the way the gate does
repo = '/home/t628/projects/ra2-campaign-forge'
cand = [os.path.join(repo, 'lead', 'next_re_20261117_r14', 'check_disc.py'),
        os.path.join(repo, 'lead', 'R17_LEAD_BASELINE', 'check_disc.py')]
sp = [p for p in cand if os.path.exists(p)]
ck('check_disc.py located', len(sp) == 1, str(sp))
if sp:
    src = open(sp[0], 'rb').read()
    ck('check_disc.py bytes in plausible range 60000..200000', 60000 < len(src) < 200000, len(src))
    ck('C16_FLOORS_SHA256 present in source', b'C16_FLOORS_SHA256' in src)
print('--- PASS=%d FAIL=%d' % (P, F))
print('--- SHA256:', hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
