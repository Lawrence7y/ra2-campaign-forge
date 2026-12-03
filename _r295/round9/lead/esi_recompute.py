#!/usr/bin/env python3
"""R295 round9 lead corrected-field recompute of esi last-write facts."""
import sys, re
sys.path.insert(0, '_r295')
from lib295 import Corpus, Chk

c = Corpus()
chk = Chk('esi_correct')

def last_esi_write(call):
    i = c.idx(call)
    for j in range(i - 1, max(-1, i - 41), -1):
        a, bs, mn, op = c.ins[j]
        if mn in ('mov', 'lea', 'xor') and op.strip().startswith('esi,'):
            return c.ins[j]
    return None

w1 = last_esi_write(0x5d76a9)
w2 = last_esi_write(0x4f1fe1)
print('ESI_LAST_5d76a9', w1)
print('ESI_LAST_4f1fe1', w2)
chk.ok(w1 is not None and '0x6c' in w1[3], 'ESI_5d76a9_6c')
chk.ok(w2 is not None and '0x24' in w2[3], 'ESI_4f1fe1_24')
chk.ok(w1 is not None and w2 is not None and w1[3] != w2[3], 'ESI_DISTINCT')
chk.report()
print('DONE-ESI9')
