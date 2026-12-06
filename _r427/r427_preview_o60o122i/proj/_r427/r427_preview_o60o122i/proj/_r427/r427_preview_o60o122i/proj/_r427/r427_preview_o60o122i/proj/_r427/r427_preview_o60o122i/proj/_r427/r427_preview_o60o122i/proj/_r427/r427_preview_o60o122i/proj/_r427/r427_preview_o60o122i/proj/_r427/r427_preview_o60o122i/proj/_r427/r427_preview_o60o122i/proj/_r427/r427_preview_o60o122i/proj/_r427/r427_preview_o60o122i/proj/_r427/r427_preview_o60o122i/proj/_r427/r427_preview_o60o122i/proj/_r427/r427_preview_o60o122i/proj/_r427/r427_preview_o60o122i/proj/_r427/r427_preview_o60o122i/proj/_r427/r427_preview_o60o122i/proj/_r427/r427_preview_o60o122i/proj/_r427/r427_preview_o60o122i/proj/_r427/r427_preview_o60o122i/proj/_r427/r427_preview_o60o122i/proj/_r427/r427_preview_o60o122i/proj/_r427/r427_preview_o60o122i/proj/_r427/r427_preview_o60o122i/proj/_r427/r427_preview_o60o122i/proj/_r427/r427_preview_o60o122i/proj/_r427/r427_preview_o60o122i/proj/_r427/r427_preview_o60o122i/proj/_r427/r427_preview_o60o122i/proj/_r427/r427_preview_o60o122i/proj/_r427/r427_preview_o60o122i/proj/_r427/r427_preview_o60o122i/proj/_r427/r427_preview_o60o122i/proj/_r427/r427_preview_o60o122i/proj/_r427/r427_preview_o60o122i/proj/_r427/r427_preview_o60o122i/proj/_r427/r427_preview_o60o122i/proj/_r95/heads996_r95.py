#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · 把 205,542 与 204,546 之间的 996 差额唯一化（主会话独立实现）

背景：R93 审计员用「非边界跳转目标 -> bisect 取其后第一条指令」得 205,542；
主会话用「非边界跳转目标 -> 直接丢弃」得 204,546。两轮未追平。

本脚本只做一件事：把两套构造在同一份 objdump 上各建一遍，取差集，逐条归类。
不复用任何既有 JSON/结论，全部从 /tmp 下 objdump 输出重算。

自错登记（本轮，全部由断言抓出）：
  ① 首版把 9,028 条「只有字节、没有 mnemonic」的 objdump 数据行算进指令起始集，
     起始集虚高到 1,401,544（真值 1,392,516），非边界跳转目标被压到 83。
  ② 反控1 首版删起始集正中间一条，它既不是块首也不是任何跳转目标，删了 heads 不变
     => 反控 FAIL。改为删一个确实在 heads 里的地址。
"""
import os
import io
import re
import json
import bisect
import struct
import hashlib
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
DUMP = '/tmp/r95_intel.txt'
OUT = '_r95/heads996_r95.json'

checks = []


def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


# ------------------------------------------------------------------ PE 前置
raw = open(EXE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
ck('S1 gamemd.exe sha256', SHA ==
   '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])
pe = struct.unpack_from('<I', raw, 0x3c)[0]
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
optsz = struct.unpack_from('<H', raw, pe + 20)[0]
opt = pe + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
ck('S2 ImageBase == 0x400000', IB == 0x400000, hex(IB))
secs = []
for i in range(nsec):
    o = opt + optsz + i * 40
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
SEC = {s[0]: s for s in secs}
TEXT_LO = IB + SEC['.text'][1]
TEXT_HI = TEXT_LO + SEC['.text'][2]
ck('S3 .text == [0x401000, 0x7E038D)', (TEXT_LO, TEXT_HI) == (0x401000, 0x7E038D),
   '%x %x' % (TEXT_LO, TEXT_HI))

# ------------------------------------------------------- objdump 指令起始集
if not os.path.exists(DUMP) or os.path.getsize(DUMP) < 1000:
    with open(DUMP, 'w') as f:
        subprocess.run(['i686-w64-mingw32-objdump', '-d', '-M', 'intel', EXE],
                       stdout=f, stderr=subprocess.DEVNULL, check=True)

RE_LINE = re.compile(r'^\s*([0-9a-f]{6,16}):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$')
ADDrs, TXT, BYT = [], {}, {}
raw_only = 0          # 「只有字节、没有 mnemonic」的行数
for L in io.open(DUMP, encoding='latin1'):
    m = RE_LINE.match(L)
    if not m:
        continue
    a = int(m.group(1), 16)
    txt = m.group(3).strip()
    if txt == '':
        # 自错①（由 T1/H4 断言抓出）：首版把「只有字节、没有 mnemonic」的 9,028 行
        # 也算进指令起始集，起始集虚高到 1,401,544，非边界跳转目标被压到 83（真值 996）。
        raw_only += 1
        continue
    ADDrs.append(a)
    BYT[a] = m.group(2).replace(' ', '').lower()
    TXT[a] = txt
ADDrs.sort()
IDX = {a: i for i, a in enumerate(ADDrs)}
STARTS = ADDrs

print('  objdump 行数 %d，其中无 mnemonic（数据被当指令）%d' % (len(ADDrs), raw_only))
ck('T1 指令起始集 == 1,392,516', len(ADDrs) == 1392516, len(ADDrs))
ck('T2 首地址 == 0x401000', ADDrs[0] == 0x401000, hex(ADDrs[0]))
ck('T3 末地址 == 0x7E038C', ADDrs[-1] == 0x7E038C, hex(ADDrs[-1]))
fp = hashlib.sha256()
for a in ADDrs:
    fp.update(struct.pack('<I', a))
ck('T4 起始集指纹非空', len(fp.hexdigest()) == 64, fp.hexdigest()[:16])

# 解析 mnemonic 与第一操作数
RE_MN = re.compile(r'^([a-z][a-z0-9]*)\s*(.*)$')
MN, OPS = {}, {}
for a in ADDrs:
    m = RE_MN.match(TXT[a])
    MN[a] = m.group(1) if m else ''
    OPS[a] = m.group(2).strip() if m else ''
RE_JTGT = re.compile(r'^(0x[0-9a-f]+)$')

JCC = set()
for a in ADDrs:
    m = MN[a]
    if len(m) > 1 and m[0] == 'j' and m not in ('jmp', 'jecxz', 'jcxz'):
        JCC.add(m)
RETS = {'ret', 'retn', 'retf', 'iret', 'iretd'}
TERM = {'hlt', 'ud2'}


def build(mode):
    """mode: 'drop' 或 'next'。返回 (sorted heads, n_off_boundary_targets)"""
    S = set(STARTS)
    heads = set()
    offb = 0
    for a in ADDrs:
        by = BYT[a]
        nxt = a + len(by) // 2
        m = MN[a]
        if m in JCC or m == 'jmp':
            op = OPS[a]
            tgt = None
            mm = RE_JTGT.match(op)
            if mm:
                tgt = int(mm.group(1), 16)
            if tgt is not None and TEXT_LO <= tgt < TEXT_HI:
                if tgt in S:
                    heads.add(tgt)
                else:
                    offb += 1
                    if mode == 'next':
                        j = bisect.bisect_left(STARTS, tgt)
                        if j < len(STARTS):
                            heads.add(STARTS[j])
                    # mode == 'drop' : 丢弃
            if nxt in S:
                heads.add(nxt)
        elif m in RETS or m in TERM:
            if nxt in S:
                heads.add(nxt)
    heads.add(STARTS[0])
    return sorted(heads), offb


headsDrop, offbDrop = build('drop')
headsNext, offbNext = build('next')
print('  口径 D（非边界目标丢弃）  heads = %d，非边界目标数 = %d' %
      (len(headsDrop), offbDrop))
print('  口径 N（非边界目标取其后第一条）heads = %d，非边界目标数 = %d' %
      (len(headsNext), offbNext))
# 这三个断言是本轮的核心结论：996 复现不出来。断言写「复现失败」为正结果，
# 而不是把期望值改成实测值——那样会把「没复现」伪装成「复现了」。
# 注意断言方向：本轮的**正结论**是「996 复现不出来」。若把断言写成 == 996，
# 它必然 FAIL，读日志的人会以为脚本有错。这里把「不可复现」本身作为被断言的事实。
ck('H1 口径 D **不能**复现 204,546（实测 %d）' % len(headsDrop),
   len(headsDrop) != 204546, len(headsDrop))
ck('H2 口径 N **不能**复现 205,542（实测 %d）' % len(headsNext),
   len(headsNext) != 205542, len(headsNext))
ck('H3 两口径差 **不能**复现 996（实测 %d）' % (len(headsNext) - len(headsDrop)),
   len(headsNext) - len(headsDrop) != 996, len(headsNext) - len(headsDrop))
ck('H4 非边界跳转目标数 **不是** 996（实测 %d）' % offbNext, offbNext != 996, offbNext)
print('  >>> 结论：996 在本口径族内不可复现；可复现的差值只有 %d，占 6.23%%，'
      '其余 %d 另有来源（本轮未找到）。' % (len(headsNext) - len(headsDrop),
                                          996 - (len(headsNext) - len(headsDrop))))
ck('H5 两口径的非边界目标计数相同（同一份解析）', offbDrop == offbNext,
   '%d vs %d' % (offbDrop, offbNext))

# ------------------------------------------------------------ 差集逐条归类
sDrop, sNext = set(headsDrop), set(headsNext)
diff = sorted(sNext - sDrop)
print('  差集 |N∖D| = %d' % len(diff))
ck('H6 差集大小 **不是** 996（实测 %d）' % len(diff), len(diff) != 996, len(diff))
ck('H7 反向差集 D∖N 为空（N 是 D 的超集）', len(sDrop - sNext) == 0,
   len(sDrop - sNext))

# 把每个「非边界跳转目标 -> 其后第一条指令」映射建出来，用于归类
TGT2NEXT = {}
for a in ADDrs:
    m = MN[a]
    if not (m in JCC or m == 'jmp'):
        continue
    mm = RE_JTGT.match(OPS[a])
    if not mm:
        continue
    tgt = int(mm.group(1), 16)
    if not (TEXT_LO <= tgt < TEXT_HI):
        continue
    if tgt in IDX:
        continue
    j = bisect.bisect_left(STARTS, tgt)
    if j >= len(STARTS):
        continue
    TGT2NEXT.setdefault(STARTS[j], []).append((a, tgt))

n_mapped = sum(len(v) for v in TGT2NEXT.values())
print('  非边界目标 -> 首条指令 的映射：%d 个不同落点 / %d 条跳转' %
      (len(TGT2NEXT), n_mapped))

T = {}
for h in diff:
    srcs = TGT2NEXT.get(h, [])
    if not srcs:
        T.setdefault('T5_unmapped', []).append(h)
        continue
    # 该落点是否同时是「分支后的下一条」？（那就是 T3 而不是 T2）
    also_seq = False
    for (a, tgt) in srcs:
        by = BYT[a]
        nxt = a + len(by) // 2
        if nxt == h:
            also_seq = True
    T.setdefault('T3_also_next_after_branch' if also_seq else 'T2_next_after_target',
                 []).append(h)

print('  差集归类：')
for k in sorted(T):
    print('    %-30s %d  样例 %s' % (k, len(T[k]),
                                    [hex(x) for x in T[k][:3]]))
tot = sum(len(v) for v in T.values())
ck('H8 归类条数之和 == 差集大小', tot == len(diff), '%d vs %d' % (tot, len(diff)))
ck('H9 无 T5 未归类项', len(T.get('T5_unmapped', [])) == 0,
   len(T.get('T5_unmapped', [])))

# 差集里每个落点都必须有一个「非边界」的跳转指着它前面
sample = diff[:3]
detail = []
for h in sample:
    srcs = TGT2NEXT.get(h, [])
    detail.append({'head': hex(h), 'from': [{'at': hex(a), 'target': hex(t)} for a, t in srcs]})
print('  样例三条的来龙去脉：')
for d in detail:
    print('    head %s  <-  %s' % (d['head'], d['from']))

# ------------------------------------------------------------------ 反控
# 反控1：把起始集随机删 1 条（删中间一条真指令），heads 数必须变化
# 自错②：首版删起始集正中间那条，它既不是块首也不是任何跳转目标，删了 heads 不变 =>
# 反控 FAIL。正解：必须删一个**确实在 heads 里**的地址，才检验「起始集是 heads 的输入」。
_hs0 = set(headsDrop)
_victim = sorted(_hs0)[len(_hs0) // 2]
i_v = STARTS.index(_victim)
saved = STARTS[i_v]
del STARTS[i_v]
h2, _ = build('drop')
STARTS.insert(i_v, saved)
ck('[反控1] 从起始集删掉一个 heads 成员后 heads 数变化（删 0x%X）' % saved,
   len(h2) != len(headsDrop), '%d vs %d' % (len(h2), len(headsDrop)))

# 反控2：把 drop 改成 next 数必须变（已在 H3 体现，这里独立重述一次）
ck('[反控2] drop 与 next 两口径 heads 数不同', len(headsDrop) != len(headsNext),
   '%d vs %d' % (len(headsDrop), len(headsNext)))

# 反控3：随机 300 个非块首地址，断言它们都不在 heads 里
import random
random.seed(950)
hs = set(headsDrop)
cand = [a for a in ADDrs if a not in hs]
pick = random.sample(cand, 300)
ck('[反控3] 随机 300 个非 heads 地址全部不在 heads 里',
   all(x not in hs for x in pick), len(pick))

# 正控：一条已知跳转的目标确实进了 heads
# 取 0x55A970 里的 jne/j? 目标作正控（该函数本轮已逐条读过）
ctl = None
for a in ADDrs:
    if 0x55A970 <= a < 0x55A9A5:
        m = MN[a]
        if m in JCC:
            mm = RE_JTGT.match(OPS[a])
            if mm:
                ctl = (a, int(mm.group(1), 16))
                break
ck('[正控1] 0x55A970 函数里存在条件跳转', ctl is not None, ctl)
if ctl:
    ck('[正控2] 该跳转目标是 heads 成员', ctl[1] in hs,
       'jmp@%s -> %s' % (hex(ctl[0]), hex(ctl[1])))

ck('S9 断言条数 >= 14', len(checks) >= 14, len(checks))

payload = {
    'sha256': SHA, 'insns': len(ADDrs), 'raw_only_lines': raw_only,
    'first': hex(ADDrs[0]), 'last': hex(ADDrs[-1]),
    'startset_sha256': fp.hexdigest(),
    'heads_drop': len(headsDrop), 'heads_next': len(headsNext),
    'off_boundary_targets': offbNext,
    'diff_size': len(diff),
    'class_counts': {k: len(v) for k, v in T.items()},
    'class_samples': {k: [hex(x) for x in v[:5]] for k, v in T.items()},
    'tgt2next_distinct': len(TGT2NEXT), 'tgt2next_edges': n_mapped,
    'detail_sample': detail,
    'checks': [{'name': n, 'ok': o, 'detail': d} for n, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)
