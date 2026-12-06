#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 测量：卡 mtime 落在哪两个主快照之间；delta 与「缺失快照」的关系。
只读，不写任何 live 文件。数字实测打印。"""
import os, re, glob, datetime, io

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASE = os.path.join(R14, 'R17_LEAD_BASELINE')
CARDS= os.path.join(R14, '_cards')
TZ   = datetime.timezone(datetime.timedelta(hours=8))
DATE = '2026-11-22'

def hhmmss(s):
    return datetime.datetime.strptime(DATE+s, '%Y-%m-%d%H%M%S').replace(tzinfo=TZ)

# ---- 主快照（非 add）----
snap = {}
for p in glob.glob(os.path.join(BASE, 'STATUS_BOARD.before_r*_*.md')):
    m = re.match(r'^STATUS_BOARD\.before_r(\d+)(add\d*)?_(\d{6})\.md$', os.path.basename(p))
    if not m: continue
    if m.group(2): continue
    snap[int(m.group(1))] = hhmmss(m.group(3))
rounds = sorted(snap)
print('主快照 %d 份，round %d..%d' % (len(rounds), rounds[0], rounds[-1]))
gaps = [(a, b) for a, b in zip(rounds, rounds[1:]) if b != a+1]
print('快照编号缺口（缺失轮）:')
for a, b in gaps:
    print('   r%d -> r%d : 缺 %s' % (a, b, ','.join('r%d' % x for x in range(a+1, b))))
# 时间序（应为单调递增）
mono = all(snap[rounds[i]] < snap[rounds[i+1]] for i in range(len(rounds)-1))
print('时间单调递增:', mono)

# ---- 卡 ----
cards = []
for p in glob.glob(os.path.join(CARDS, '*.md')):
    b = os.path.basename(p)
    ms = re.findall(r'R(\d+)', b)
    if not ms: continue
    # 取最后一个 R 序号作为轮次标签（R17-R55-* -> 55；R55-T1-* -> 55）
    lab = int(ms[-1])
    cards.append((lab, b, datetime.datetime.fromtimestamp(os.path.getmtime(p), TZ)))
print('卡总数 %d' % len(cards))

# ---- 落入区间 ----
def interval(t):
    k = None
    for i in range(len(rounds)-1):
        if snap[rounds[i]] <= t < snap[rounds[i+1]]:
            return i
    return None

rows = []
for lab, name, t in cards:
    i = interval(t)
    if i is None: continue
    lo, hi = rounds[i], rounds[i+1]
    # 索引 delta：卡标签应满足 lo=lab-1, hi=lab（H_NEW）
    d_idx = i - (rounds.index(lab) - 1) if lab in snap else None
    # 轮号 delta：i 对应「lo 轮」，H_NEW 下应 lo == lab-1
    d_lab = lo - (lab - 1)
    rows.append((lab, name, t.strftime('%H:%M:%S'), 'r%d..r%d' % (lo, hi), d_lab))

from collections import Counter
print('按轮号 delta 分布（0 = 卡落在 [before_r(N-1), before_rN) 即 H_NEW）:')
for k, v in sorted(Counter(r[4] for r in rows).items(), key=lambda x: -x[1]):
    print('   delta=%+d : %d' % (k, v))
print()
print('delta != 0 的卡:')
for r in sorted([r for r in rows if r[4] != 0], key=lambda x: (x[4], x[2])):
    print('   delta=%+d  %-34s %s  区间 %s' % (r[4], r[1][:34], r[2], r[3]))
print()
print('delta=0 的卡数 %d' % sum(1 for r in rows if r[4] == 0))
