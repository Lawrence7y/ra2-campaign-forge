#!/usr/bin/env python3
"""R225 W6: read-back verification of all four pieces after write."""
import hashlib, os, re
ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
SPEC = [('R14', TIER + '/R14_COMMON.md', 1081), ('GOAL', ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
        ('LOCK', ROOT + '/lead/LEAD_LOCK', 137), ('BOARD', TIER + '/STATUS_BOARD.md', 0),
        ('ARCH', TIER + '/BOARD_ARCHIVE.md', 2952)]
for nm, p, cr in SPEC:
    b = open(p, 'rb').read()
    ck('%s CR == %d' % (nm, cr), b.count(b'\r') == cr, b.count(b'\r'))
    print('     bytes=%d lines=%d sha=%s' % (len(b), b.count(b'\n'), hashlib.sha256(b).hexdigest()[:16]))

r14 = open(TIER + '/R14_COMMON.md', 'rb').read().decode()
goal = open(ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 'rb').read().decode()
lock = open(ROOT + '/lead/LEAD_LOCK', 'rb').read().decode()
board = open(TIER + '/STATUS_BOARD.md', 'rb').read().decode()

ck('R14 has 2.271 and 2.270 still last-2', '## 2.270' in r14 and '## 2.271' in r14
   and r14.rindex('## 2.270') < r14.rindex('## 2.271'))
ck('GOAL has 1321 after 1320', '## §1320' in goal and '## §1321' in goal
   and goal.rindex('## §1320') < goal.rindex('## §1321'))
ck('LOCK has QZAN after QZAM', '## QZAM' in lock and '## QZAN' in lock
   and lock.rindex('## QZAM') < lock.rindex('## QZAN'))
ck('BOARD has 第 225 轮 after 第 224 轮', '第 224 轮' in board and '第 225 轮' in board
   and board.rindex('第 224 轮') < board.rindex('第 225 轮'))
n = board.count('\n')
ck('BOARD lines <= 300', n <= 300, n)
ck('BOARD lines >= 260 -> archive was due but done? (informational)', True, n)

# spot-check numbers present
for tok in ('0x87c480', '0x7f97a4', '0x87c370', '0x7d60b5', '0x7d6aa2', '0x7d6830', '0x7d6624',
            '0x7d6146', '0x7d68fb', '0xa8', '0xb782a4', '0xb782a8', '0xb782ac', '0x7d6a1d',
            '0x7d67f9', '0x87c7a0', '0x2e', 'BSS', '0x87e000', '0x49a110', '0x7dafee'):
    ck('R14 contains %s' % tok, tok in r14)
for nm, txt in (('GOAL', goal), ('LOCK', lock), ('BOARD', board)):
    for tok in ('0x87c480', '0x7d6aa2', '0xb782a4', '0x7d6a1d'):
        ck('%s contains %s' % (nm, tok), tok in txt)

# binary untouched
h = hashlib.sha256(open(ROOT + '/ra2bench/gamemd.exe', 'rb').read()).hexdigest()
ck('binary sha unchanged', h == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', h)

# backups present
for nm, p, cr in SPEC[:4]:
    dst = '%s/%s.before_r225_%s.bak' % (ROOT + '/R17_LEAD_BASELINE', os.path.basename(p), nm)
    ck('backup exists %s' % nm, os.path.exists(dst), dst)
print('\nFAILS:', fails if fails else 'none')
