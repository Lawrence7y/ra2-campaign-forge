#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R91 写盘纪律：断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。全 LF。"""
import os, sys, json, hashlib

ROOT = '/home/t628/projects/ra2-campaign-forge'
LEAD = ROOT + '/lead'
NR = LEAD + '/next_re_20261117_r14'
BK = json.load(open(ROOT + '/_r91/backups_r91.json'))

checks = []
def ck(n, cond, detail=''):
    checks.append((n, bool(cond), str(detail)))
    print(('PASS ' if cond else 'FAIL ') + n + ((' | ' + str(detail)) if detail else ''))

def seg(p):
    return open(ROOT + '/_r91/' + p, 'rb').read()

# 计划：key -> (路径, 期望 CR, 追加段, 备份记录键)
PLAN = [
    ('R14_COMMON', NR + '/R14_COMMON.md', 1081, 'seg_common.md', 'R14_COMMON.md'),
    ('LEAD_LOCK', LEAD + '/LEAD_LOCK', 137, 'seg_lock.md', 'LEAD_LOCK'),
    ('LEDGER', LEAD + '/GOAL_THREE_TARGETS_20261018.md', 337, 'seg_ledger.md',
     'GOAL_THREE_TARGETS'),
    ('BOARD', NR + '/STATUS_BOARD.md', 0, 'seg_board.md', 'STATUS_BOARD.md'),
]

# --- 前置断言：现盘 sha256 / CR 必须等于备份时记录 ---
for name, path, want_cr, segf, bkey in PLAN:
    cur = open(path, 'rb').read()
    b = BK[bkey]
    ck('W0a %s 现盘 sha256 == 备份时记录' % name,
       hashlib.sha256(cur).hexdigest() == b['sha256'])
    ck('W0b %s 现盘 CR == %d' % (name, want_cr), cur.count(b'\r') == want_cr,
       cur.count(b'\r'))
    # 写入纪律 W9a：新内容必须以旧内容为前缀（防把段写进错文件）
    add = seg(segf)
    ck('W0c %s 追加段不含 CR（全 LF）' % name, add.count(b'\r') == 0)
    ck('W0d %s 追加段非空' % name, len(add) > 100, len(add))

# --- 一次性写入 ---
for name, path, want_cr, segf, bkey in PLAN:
    old = open(path, 'rb').read()
    add = seg(segf)
    new = old + add
    ck('W1 %s 新内容以旧内容为前缀（W9a）' % name, new[:len(old)] == old)
    with open(path, 'wb') as f:
        f.write(new)
    # --- 回读校验 ---
    rb = open(path, 'rb').read()
    ck('W2 %s 回读字节数 == 旧+新' % name, len(rb) == len(old) + len(add),
       '%d + %d = %d' % (len(old), len(add), len(rb)))
    ck('W3 %s 回读 CR 仍为 %d' % (name, want_cr), rb.count(b'\r') == want_cr,
       rb.count(b'\r'))
    ck('W4 %s 回读旧前缀逐字节不变' % name, rb[:len(old)] == old)
    ck('W5 %s 回读新段逐字节就位' % name, rb[len(old):] == add)
    # 旧前缀必须仍是备份内容
    ck('W6 %s 旧前缀 == 备份内容' % name, old == open(BK[bkey]['backup'], 'rb').read())

# --- 段首标题存在性 ---
expect = {
    'R14_COMMON': b'## 2.95 R91',
    'LEAD_LOCK': b'DR1.',
    'LEDGER': b'## \xc2\xa71144 R91',
    'BOARD': '第 91 轮'.encode(),
}
for name, path, want_cr, segf, bkey in PLAN:
    data = open(path, 'rb').read()
    ck('W7 %s 含本轮段首标题' % name, expect[name] in data)

# --- 看板行数上限 ---
bl = open(NR + '/STATUS_BOARD.md', 'rb').read().count(b'\n')
ck('W8 看板总行数 <= 300', bl <= 300, bl)

nf = sum(1 for _, c, _ in checks if not c)
print('\n=== write_r91: %d checks, %d FAIL ===' % (len(checks), nf))
json.dump({'checks_total': len(checks), 'checks_fail': nf},
          open(ROOT + '/_r91/write_r91.json', 'w'), indent=1)
sys.exit(0 if nf == 0 else 1)
