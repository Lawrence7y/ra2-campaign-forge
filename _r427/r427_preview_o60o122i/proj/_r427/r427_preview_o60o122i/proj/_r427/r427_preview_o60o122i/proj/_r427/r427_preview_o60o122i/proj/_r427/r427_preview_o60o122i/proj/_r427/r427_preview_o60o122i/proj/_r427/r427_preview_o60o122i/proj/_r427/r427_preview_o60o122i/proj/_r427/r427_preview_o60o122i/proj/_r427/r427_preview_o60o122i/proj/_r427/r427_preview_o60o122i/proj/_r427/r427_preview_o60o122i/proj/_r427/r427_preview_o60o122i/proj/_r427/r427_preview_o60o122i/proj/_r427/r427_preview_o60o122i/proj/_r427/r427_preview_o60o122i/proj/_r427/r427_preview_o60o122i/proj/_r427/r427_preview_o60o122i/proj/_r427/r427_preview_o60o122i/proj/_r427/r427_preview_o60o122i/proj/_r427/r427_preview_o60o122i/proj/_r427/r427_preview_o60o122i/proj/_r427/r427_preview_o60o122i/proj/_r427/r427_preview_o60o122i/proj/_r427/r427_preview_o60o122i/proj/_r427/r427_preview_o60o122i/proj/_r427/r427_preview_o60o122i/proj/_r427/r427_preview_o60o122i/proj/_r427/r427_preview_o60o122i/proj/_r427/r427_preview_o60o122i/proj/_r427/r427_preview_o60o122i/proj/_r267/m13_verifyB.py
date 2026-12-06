#!/usr/bin/env python3
# R267 m13: 对卡 B 交付数字的主会话独立复算（§2.12 规则 D 的同口径做法）
# 目标：9 槽 W/R 合计（B 报 9W/83R）、读函数入口数（B 报 27）、族聚合、跨槽直接调用边（B 报 4 条）
import re, array, bisect

ASM = '_r265/work_A/full_text.asm'
INST = re.compile(r'^\s*([0-9a-f]{6}):\t([0-9a-f ]+?)\s{2,}(\S.*?)\s*$')
LITRE = re.compile(r'0x[0-9a-f]{4,8}')

NINE = [0x87e73c + 4 * i for i in range(8)] + [0x87e75c]
LIT2 = {('0x%x' % v): v for v in NINE}

entries = array.array('I')
refs = {}
calls = {}          # target -> [site]
ninsn = 0
open_entry = True

with open(ASM, errors='replace') as fh:
    for line in fh:
        m = INST.match(line)
        if not m:
            continue
        a = int(m.group(1), 16)
        byts = m.group(2).strip()
        ins = m.group(3).strip()
        ninsn += 1
        op = ins.split()[0]
        if open_entry and op not in ('nop', 'int3'):
            entries.append(a)
            open_entry = False
        if op in ('ret', 'jmp') or ins.startswith('ret '):
            open_entry = True
        if '0x' not in ins:
            continue
        got = [LIT2[x] for x in LITRE.findall(ins) if x in LIT2]
        if got:
            refs[a] = (byts, ins, got)
        if op in ('call', 'jmp'):
            mm = LITRE.search(ins)
            if mm:
                calls.setdefault(int(mm.group(0), 16), []).append(a)

ENT = array.array('I', entries)

def func_of(a):
    i = bisect.bisect_right(ENT, a) - 1
    return ENT[i] if i >= 0 else None

def cls(ins, va):
    lit = '0x%x' % va
    op = ins.split()[0]
    if op in ('push', 'cmp', 'test', 'call', 'jmp', 'lea'):
        return 'O'
    dst = ins.split(',')[0]
    return 'W' if lit in dst else 'R'

print('=== 0 基线 ===')
print('instructions=%d  boundary_entries=%d  refs_hit=%d' % (ninsn, len(ENT), len(refs)))

print('\n=== 1 九槽逐槽 W/R（B 卡报 9W/83R）===')
totW = totR = 0
readers = {}
wsites = []
for s in NINE:
    W = []
    R = []
    O = []
    for a in sorted(refs):
        byts, ins, got = refs[a]
        if s not in got:
            continue
        c = cls(ins, s)
        (W if c == 'W' else (R if c == 'R' else O)).append(a)
    totW += len(W)
    totR += len(R)
    wsites += [(s, a) for a in W]
    print('  0x%x  W=%d R=%d O=%d  W=%s' % (s, len(W), len(R), len(O), ['%06x' % x for x in W]))
    for a in R:
        f = func_of(a)
        readers.setdefault(f, set()).add(s)
print('  合计 W=%d R=%d' % (totW, totR))

print('\n=== 2 读函数入口数（B 卡报 27；R266 记录 26）===')
print('  readers=%d' % len(readers))
for f in sorted(readers):
    print('   %06x -> %s' % (f, ['0x%x' % x for x in sorted(readers[f])]))

print('\n=== 3 按读槽集合分族 ===')
groups = {}
for f, ss in readers.items():
    groups.setdefault(tuple(sorted(ss)), []).append(f)
for k, v in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    print('   %-58s members=%2d %s' % (['0x%x' % x for x in k], len(v), ['%06x' % x for x in v]))
print('   最大族=%d  族数=%d' % (max(len(v) for v in groups.values()), len(groups)))

print('\n=== 4 跨槽直接调用边（F1 读槽 i -> F2 读槽 j，i!=j）===')
edges = []
for f1, s1 in readers.items():
    for tgt in (f1,):
        pass
for tgt, sites in calls.items():
    f2 = tgt
    if f2 not in readers:
        continue
    for a in sites:
        f1 = func_of(a)
        if f1 is None or f1 not in readers:
            continue
        if f1 == f2:
            continue
        for si in readers[f1]:
            for sj in readers[f2]:
                if si != sj:
                    edges.append((f1, si, f2, sj, a))
print('  edges=%d' % len(edges))
for e in edges[:40]:
    print('   (%06x, 0x%x) -> (%06x, 0x%x) site=%06x' % e)

print('\n=== 5 每槽族数（同族=直接调用边或同读集合）===')
for s in NINE:
    fs = [f for f in readers if s in readers[f]]
    # 并查集：同读集合合并
    parent = {f: f for f in fs}
    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    def uni(x, y):
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx
    byset = {}
    for f in fs:
        byset.setdefault(tuple(sorted(readers[f])), []).append(f)
    for v in byset.values():
        for x in v[1:]:
            uni(v[0], x)
    for tgt, sites in calls.items():
        if tgt not in parent:
            continue
        for a in sites:
            f1 = func_of(a)
            if f1 in parent:
                uni(f1, tgt)
    print('   槽 0x%x  readers=%2d families=%d unique=%s' %
          (s, len(fs), len({find(f) for f in fs}), len({find(f) for f in fs}) == 1))
