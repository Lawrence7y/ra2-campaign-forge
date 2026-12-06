#!/usr/bin/env python3
# R267 m1: 单次流式扫描 .text 反汇编文本（口径 v2）
# 入口表口径：上一条 ret / ret imm16 / jmp 之后、跳过 nop|int3 填充的第一条指令（不含直接目标）
# 另建 target 表：全部直接 call/jmp 目标，用于调用图
import re, array, bisect, sys, collections

ASM = '_r265/work_A/full_text.asm'
INST = re.compile(r'^\s*([0-9a-f]{6}):\t([0-9a-f ]+?)\s{2,}(\S.*?)\s*$')
HP = re.compile(r'0x([0-9a-f]{4,8})')

WATCHFN = [0x406b10, 0x406d40, 0x406de0, 0x406e60, 0x406e80, 0x406ea0, 0x406ec0,
           0x406ee0, 0x406f00, 0x406f40, 0x406f70, 0x407000, 0x407010, 0x407020,
           0x407040, 0x407060, 0x407070, 0x407080, 0x407090, 0x4070b0, 0x407100,
           0x407150, 0x407160, 0x407170, 0x4071a0, 0x4071c0, 0x4072b0, 0x4072c0,
           0x4072d0, 0x4072e0, 0x40a940, 0x40a950, 0x4011c0, 0x403ed0, 0x403530]
TGT = set(WATCHFN)

entries = array.array('I')
refs = {}
callmap = {}
allsites = 0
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
        low = False
        for mm in HP.finditer(ins):
            v = int(mm.group(1), 16)
            if 0x87e700 <= v < 0x87e900:
                low = True
                break
        if low:
            refs[a] = (byts, ins)
        if op in ('call', 'jmp'):
            mm = HP.search(ins)
            if mm:
                t = int(mm.group(1), 16)
                if t in TGT:
                    callmap.setdefault(t, []).append(a)

ENT = array.array('I', entries)

def func_of(a):
    i = bisect.bisect_right(ENT, a) - 1
    return ENT[i] if i >= 0 else None

def cls(ins, va):
    lit = '0x%x' % va
    if lit not in ins:
        return '?'
    op = ins.split()[0]
    if op in ('push', 'cmp', 'test', 'call', 'jmp', 'lea'):
        return 'O'
    dst = ins.split(',')[0]
    return 'W' if lit in dst else 'R'

SLOTS = [0x87e724, 0x87e728, 0x87e72c, 0x87e730, 0x87e734, 0x87e738, 0x87e73c,
         0x87e75c, 0x87e760, 0x87e764, 0x87e8a0]

print('=== 0 基线（正控：instructions 应与 R265 记录 1392516 相等）===')
print('instructions=%d  boundary_entries=%d  refs_in_0x87e7xx..900=%d' % (ninsn, len(ENT), len(refs)))
print('entry_first=0x%x entry_last=0x%x' % (ENT[0], ENT[-1]))

print('\n=== 1 槽读写普查（push/cmp/test/call/jmp/lea 记 O）===')
for s in SLOTS:
    W = R = O = 0
    lines = []
    for a in sorted(refs):
        byts, ins = refs[a]
        if '0x%x' % s not in ins:
            continue
        c = cls(ins, s)
        f = func_of(a)
        if c == 'W':
            W += 1
        elif c == 'R':
            R += 1
        else:
            O += 1
        lines.append('   %s %06x [%-21s] %-44s in %s' % (c, a, byts, ins, ('%06x' % f) if f else '?'))
    print('\n-- 0x%x  W=%d R=%d O=%d' % (s, W, R, O))
    print('\n'.join(lines))

print('\n=== 2 watch 函数直接调用面（站点 -> 调用者函数）===')
for f in WATCHFN:
    cs = callmap.get(f, [])
    callers = sorted({func_of(c) for c in cs if func_of(c) is not None})
    print('  fn %06x  sites=%2d %s' % (f, len(cs), ['%06x' % c for c in cs[:24]]))
    print('        callers=%d %s' % (len(callers), ['%06x' % c for c in callers[:24]]))

print('\n=== 3 邻域 0x87e700..0x87e900 每个 4 字节对齐地址被指令引用次数 ===')
c2 = collections.Counter()
for a in sorted(refs):
    byts, ins = refs[a]
    for mm in HP.finditer(ins):
        v = int(mm.group(1), 16)
        if 0x87e700 <= v < 0x87e900:
            c2[v] += 1
            break
for va in range(0x87e700, 0x87e900, 4):
    print('   0x%06x : %d' % (va, c2.get(va, 0)))
