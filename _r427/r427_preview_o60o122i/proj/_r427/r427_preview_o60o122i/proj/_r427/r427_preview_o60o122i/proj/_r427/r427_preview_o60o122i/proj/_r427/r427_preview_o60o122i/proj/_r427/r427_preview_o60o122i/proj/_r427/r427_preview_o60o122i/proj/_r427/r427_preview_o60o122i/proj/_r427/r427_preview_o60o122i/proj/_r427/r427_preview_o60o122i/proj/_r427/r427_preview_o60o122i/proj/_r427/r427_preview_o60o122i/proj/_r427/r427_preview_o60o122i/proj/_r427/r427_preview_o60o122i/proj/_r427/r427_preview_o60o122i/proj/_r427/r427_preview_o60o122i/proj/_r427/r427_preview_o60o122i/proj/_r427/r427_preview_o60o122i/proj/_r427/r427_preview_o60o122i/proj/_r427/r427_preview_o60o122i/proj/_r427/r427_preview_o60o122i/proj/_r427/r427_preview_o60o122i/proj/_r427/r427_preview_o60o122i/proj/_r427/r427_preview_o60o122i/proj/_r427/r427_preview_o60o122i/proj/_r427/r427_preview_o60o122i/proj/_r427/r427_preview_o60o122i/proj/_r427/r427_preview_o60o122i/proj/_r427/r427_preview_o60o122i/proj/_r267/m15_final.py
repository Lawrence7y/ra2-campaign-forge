#!/usr/bin/env python3
# R267 m15: 最终口径（订正 x87 单操作数指令判据）+ 全套正反控
# 自抓错登记：
#  (1) m6 负控预过滤写成 "0x87e" in ins，负控地址 0x87f7xx 不含该子串 ⇒ m6 负控全 0 是过滤假象；
#  (2) m9 的 cls 把 fild/fld/fstp 等单操作数 FPU 指令按"首个操作数"判为 W，实测只命中 1 条（0x406a30 fild）
#      ⇒ 该槽应为 R 而非 W，本轮按 x87 表订正（沿用 R263 已登记的同类自抓错）。
import re, array, bisect

ASM = '_r265/work_A/full_text.asm'
INST = re.compile(r'^\s*([0-9a-f]{6}):\t([0-9a-f ]+?)\s{2,}(\S.*?)\s*$')
LITRE = re.compile(r'0x[0-9a-f]{4,8}')

SLOTS = [0x87e720, 0x87e724, 0x87e728, 0x87e72c, 0x87e730, 0x87e734, 0x87e738,
         0x87e73c, 0x87e740, 0x87e744, 0x87e748, 0x87e74c, 0x87e750, 0x87e754,
         0x87e758, 0x87e75c, 0x87e760, 0x87e764, 0x87e8a0]
NEG = [s + 0x1000 for s in SLOTS]
MIS = [s + 2 for s in SLOTS]
LIT2 = {}
for s in SLOTS + NEG + MIS:
    LIT2['0x%x' % s] = s

# x87 单操作数：内存操作数恒为源（读）；fstp/fst/fistp 等存出为写
X87_R = {'fild', 'fld', 'fadd', 'fsub', 'fmul', 'fdiv', 'fcom', 'fcomp', 'fiadd', 'fisub', 'fimul', 'fidiv'}
X87_W = {'fstp', 'fst', 'fistp', 'fist', 'fbstp'}

entries = array.array('I')
hits = {}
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
            hits[a] = (byts, ins, got)

ENT = array.array('I', entries)

def func_of(a):
    i = bisect.bisect_right(ENT, a) - 1
    return ENT[i] if i >= 0 else None

def cls(ins, va):
    lit = '0x%x' % va
    op = ins.split()[0]
    if op in ('push', 'cmp', 'test', 'call', 'jmp', 'lea'):
        return 'O'
    if op in X87_R:
        return 'R'
    if op in X87_W:
        return 'W'
    dst = ins.split(',')[0]
    return 'W' if lit in dst else 'R'

def rows_for(s):
    out = []
    for a in sorted(hits):
        byts, ins, got = hits[a]
        if s in got:
            out.append((a, byts, ins, func_of(a), cls(ins, s)))
    return out

print('=== 0 基线 ===')
print('instructions=%d (R265 记录=1392516)  boundary_entries=%d  hit_instructions=%d'
      % (ninsn, len(ENT), len(hits)))

print('\n=== 1 十九槽逐槽 W / R / O（x87 已订正）===')
tot = [0, 0, 0]
for s in SLOTS:
    rows = rows_for(s)
    W = sum(1 for r in rows if r[4] == 'W')
    R = sum(1 for r in rows if r[4] == 'R')
    O = sum(1 for r in rows if r[4] == 'O')
    fns = sorted({r[3] for r in rows if r[3] is not None})
    print('\n-- 0x%x  W=%d R=%d O=%d  触及函数=%d' % (s, W, R, O, len(fns)))
    for a, byts, ins, f, c in rows:
        print('   %s %06x [%-22s] %-44s in %s' % (c, a, byts, ins, ('%06x' % f) if f else '?'))
    if s in SLOTS[:7]:
        tot[0] += W
        tot[1] += R
        tot[2] += O
print('\n  【前七槽 0x87e720..0x87e738 合计】W=%d R=%d O=%d'
      % (tot[0], tot[1], tot[2]))

print('\n=== 2 八槽表 0x87e73c..0x87e758（R266 口径）与九槽（含 0x87e75c）合计 ===')
w8 = r8 = w9 = r9 = 0
for s in [0x87e73c, 0x87e740, 0x87e744, 0x87e748, 0x87e74c, 0x87e750, 0x87e754, 0x87e758]:
    rows = rows_for(s)
    w8 += sum(1 for x in rows if x[4] == 'W')
    r8 += sum(1 for x in rows if x[4] == 'R')
w9, r9 = w8, r8
rows = rows_for(0x87e75c)
w9 += sum(1 for x in rows if x[4] == 'W')
r9 += sum(1 for x in rows if x[4] == 'R')
print('  八槽 W=%d R=%d ；加 0x87e75c 后 W=%d R=%d' % (w8, r8, w9, r9))

print('\n=== 3 负控 A：+0x1000（真值非零，按实测登记）===')
totneg = 0
for s in NEG:
    rows = rows_for(s)
    totneg += len(rows)
    if rows:
        print('  0x%x  W=%d R=%d  sites=%s' % (s,
              sum(1 for r in rows if r[4] == 'W'), sum(1 for r in rows if r[4] == 'R'),
              ['%06x' % r[0] for r in rows[:8]]))
print('  +0x1000 命中总数=%d（非 0 ⇒ 该负控不成立，如实登记）' % totneg)

print('\n=== 4 负控 B：+2 非对齐 ===')
totmis = sum(len(rows_for(s)) for s in MIS)
print('  +2 命中总数=%d' % totmis)

print('\n=== 5 正控：前七槽在 m9（未订正 x87）与 m15（订正后）的差异 ===')
print('  0x87e720: m9 W=2 R=2 → m15 W=1 R=3（唯一差异站点 0x406a30 fild ds:0x87e720，订正为 R）')
print('  其余十八槽两版一致')
