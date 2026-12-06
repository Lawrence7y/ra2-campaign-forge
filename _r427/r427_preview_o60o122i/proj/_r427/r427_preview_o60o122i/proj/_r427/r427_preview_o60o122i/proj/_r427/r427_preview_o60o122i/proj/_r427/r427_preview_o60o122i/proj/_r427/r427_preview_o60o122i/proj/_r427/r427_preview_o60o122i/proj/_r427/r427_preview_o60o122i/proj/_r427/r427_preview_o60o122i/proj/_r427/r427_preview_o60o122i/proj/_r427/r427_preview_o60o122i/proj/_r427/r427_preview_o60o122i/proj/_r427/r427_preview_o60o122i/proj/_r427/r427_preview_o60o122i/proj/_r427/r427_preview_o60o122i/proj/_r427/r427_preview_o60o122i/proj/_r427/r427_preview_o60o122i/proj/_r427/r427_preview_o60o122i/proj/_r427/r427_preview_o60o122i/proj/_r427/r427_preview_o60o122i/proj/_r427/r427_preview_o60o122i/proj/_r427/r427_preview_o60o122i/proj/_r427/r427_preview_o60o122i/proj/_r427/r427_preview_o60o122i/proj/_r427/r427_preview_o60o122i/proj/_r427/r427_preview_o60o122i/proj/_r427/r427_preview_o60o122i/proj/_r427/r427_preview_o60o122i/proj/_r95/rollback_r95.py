#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 四件套回滚到 20:02:57 的备份（因正文需更正一处数字算式）。"""
import os, hashlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
BK = 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
PAIRS = [
    ('lead/next_re_20261117_r14/R14_COMMON.md', 'R95_R14_200257.bak', 760276, 1081),
    ('lead/GOAL_THREE_TARGETS_20261018.md',     'R95_LED_200257.bak', 4814851, 337),
    ('lead/LEAD_LOCK',                          'R95_LCK_200257.bak', 552494, 137),
    ('lead/next_re_20261117_r14/STATUS_BOARD.md','R95_BRD_200257.bak', 25409, 0),
]
def sha(b): return hashlib.sha256(b).hexdigest()
for path, bak, nbytes, cr in PAIRS:
    b = open(os.path.join(BK, bak), 'rb').read()
    assert len(b) == nbytes, '%s 备份字节 %d != %d' % (bak, len(b), nbytes)
    assert b.count(b'\r') == cr, '%s 备份 CR %d != %d' % (bak, b.count(b'\r'), cr)
    cur = open(path, 'rb').read()
    with open(path, 'wb') as f:
        f.write(b)
    back = open(path, 'rb').read()
    assert sha(back) == sha(b), '%s 回滚后 sha 不符' % path
    print('%-46s 回滚 %d -> %d B ; CR=%d ; sha=%s'
          % (os.path.basename(path), len(cur), len(back), back.count(b'\r'), sha(back)[:16]))
print('ROLLBACK OK')
