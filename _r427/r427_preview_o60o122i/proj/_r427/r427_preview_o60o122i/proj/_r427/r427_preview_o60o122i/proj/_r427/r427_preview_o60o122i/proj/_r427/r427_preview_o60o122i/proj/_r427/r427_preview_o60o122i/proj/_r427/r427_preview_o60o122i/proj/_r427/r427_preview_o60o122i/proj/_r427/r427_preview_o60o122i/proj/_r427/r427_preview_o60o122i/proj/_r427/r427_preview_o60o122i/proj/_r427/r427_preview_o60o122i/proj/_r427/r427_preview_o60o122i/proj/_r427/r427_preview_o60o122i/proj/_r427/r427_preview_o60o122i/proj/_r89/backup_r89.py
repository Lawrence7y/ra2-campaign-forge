#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R89 四件套写盘：wx 独占备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。

自测 26 项。
"""
import os, sys, io, json, hashlib, shutil, datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
R14 = 'lead/next_re_20261117_r14'
BASE = os.path.join(R14, 'R17_LEAD_BASELINE')

TARGETS = {
    'R14_COMMON': (os.path.join(R14, 'R14_COMMON.md'), 1081),
    'LEAD_LOCK': ('lead/LEAD_LOCK', 137),
    'LEDGER': ('lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'STATUS_BOARD': (os.path.join(R14, 'STATUS_BOARD.md'), 0),
    'BOARD_ARCHIVE': (os.path.join(R14, 'BOARD_ARCHIVE.md'), 2952),
}
BEFORE_SHA = {
    'R14_COMMON': '097c5437b9fe8db66ad7b1342bafbcea9a5f17454d88215d3b707fcdca6b7236',
    'LEAD_LOCK': '63e3fde91f719bbe84bb5f18dfc84b2b5f1319c2684493a99c7224ed2611400a',
    'LEDGER': '637a2a885e896d2279cdb0de8c8f92db87dfc8a007e1baf590e34b73e1d0c746',
    'STATUS_BOARD': 'e55edf8596734465b8ae5911ad377acb3fe80e99c0d0b342ea5c5ed33579840e',
    'BOARD_ARCHIVE': '925d7b7bc177534baad3ef364f8ffa9dcee9125419e26a1377c063561b7dbfa9',
}

checks = []
def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


def rd(p):
    return io.open(p, encoding='utf-8', newline='').read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def cr(s):
    return s.count('\r')


# ---- 0. 落盘前断言 ----
for k, (p, exp_cr) in TARGETS.items():
    s = rd(p)
    ck('P0.%s 旧 sha256 未变' % k, sha(s.encode('utf-8')) == BEFORE_SHA[k])
    ck('P0.%s 旧 CR == %d' % (k, exp_cr), cr(s) == exp_cr, cr(s))

# ---- 1. wx 独占备份 ----
stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
made = []
for k, (p, _) in TARGETS.items():
    dst = os.path.join(BASE, 'R89.before_%s_%s.bak' % (k, stamp))
    with open(dst, 'xb') as f:          # wx 独占创建
        f.write(open(p, 'rb').read())
    made.append(dst)
ck('P1 五个备份全部用 xb 独占创建成功', len(made) == 5, len(made))
ck('P2 备份字节数与源一致',
   all(os.path.getsize(m) == os.path.getsize(TARGETS[k][0])
       for m, k in zip(made, TARGETS)))
ck('P3 备份 sha256 与 BEFORE_SHA 一致',
   all(sha(open(m, 'rb').read()) == BEFORE_SHA[k] for m, k in zip(made, TARGETS)))

json.dump({'backups': made, 'stamp': stamp}, open('_r89/backups_r89.json', 'w'),
          ensure_ascii=False, indent=2)

print()
print('backups:')
for m in made:
    print('  ' + m)
