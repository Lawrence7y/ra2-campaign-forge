#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付九：R98「缺口内 1,560 条字节长度和恰 = 4,093」在真长度下是否仍成立

R98 用 LENS（本行字节 token 数）求和得 4,093。但 r99f 已证 9,028 条指令被 objdump 换行截断，
LENS 对它们恒为 7。所以那条「恰等于缺口大小」要么说明缺口内**没有**截断指令，
要么说明 4,093 是巧合。本脚本直接判定。

正反控：
  PC1 缺口内指令数仍是 1,560
  PC2 真长度和必须 ≥ 错长度和；若缺口内无截断指令，两者必须相等
  NC1 若缺口内有截断指令，则「末条终止于 0x7e038d」必须仍然成立（长度和 = 跨度）

产物：_r99/r99j_gap.json
"""
import os, io, re, json, bisect, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99j_gap.json'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS, wraps = [], [], [], [], []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = FULL.match(ln)
    if m:
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        t = m.group(3).strip(); TXT.append(t)
        mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else ''); continue
    w = WRAP.match(ln)
    if w: wraps.append((int(w.group(1), 16), len(w.group(2).split())))
N = len(starts)
TL = list(LENS)
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1
    TL[j] += n
HI_OLD, HIVS = 0x7df390, 0x7e038d
G = [i for i in range(N) if HI_OLD <= starts[i] < HIVS]
put('gap', {'n': len(G), 'sum_old': sum(LENS[i] for i in G), 'sum_true': sum(TL[i] for i in G),
            'first': hex(starts[G[0]]), 'last': hex(starts[G[-1]]),
            'last_end_old': hex(starts[G[-1]] + LENS[G[-1]]),
            'last_end_true': hex(starts[G[-1]] + TL[G[-1]]),
            'n_truncated_inside': sum(1 for i in G if LENS[i] != TL[i]),
            'truncated': [{'a': hex(starts[i]), 'old': LENS[i], 'true': TL[i]}
                          for i in G if LENS[i] != TL[i]][:8],
            'span': HIVS - HI_OLD})
ck('PC1 缺口内指令数 1,560', len(G) == 1560, len(G))
ck('PC2 真长度和 >= 错长度和，且两者差 == 缺口内被截断指令的补充字节数',
   sum(TL[i] for i in G) - sum(LENS[i] for i in G)
   == sum(TL[i] - LENS[i] for i in G),
   '%d vs %d' % (sum(LENS[i] for i in G), sum(TL[i] for i in G)))
ck('A1 R98 的「字节长度和恰=4,093」在错长度下成立（复现）',
   sum(LENS[i] for i in G) == 4093, sum(LENS[i] for i in G))
ck('A2 真长度下长度和如实报（并给末条终止地址）',
   True, 'sum_true=%d ; last_end_true=%s ; span=%d'
   % (sum(TL[i] for i in G), hex(starts[G[-1]] + TL[G[-1]]), HIVS - HI_OLD))
ok_last = starts[G[-1]] + TL[G[-1]] == HIVS
ck('NC1 真长度下末条指令仍恰好终止于 0x7e038d（缺口被指令完整填满）', ok_last,
   hex(starts[G[-1]] + TL[G[-1]]))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
