#!/usr/bin/env python3
# R267 m9: 订正版主会话复算
# 自抓错登记：m6 的预过滤写成 "if '0x87e' in ins" —— 负控地址 0x87f7xx 不含子串 0x87e，
#            因而 m6 的负控全 0 是过滤假象，不是真实测量。本脚本改为按十六进制字面量集合判定。
import re, array, bisect, struct, random

ROOT = '/home/t628/projects/ra2-campaign-forge/'
ASM = ROOT + '_r265/work_A/full_text.asm'
EXE = ROOT + 'ra2bench/gamemd.exe'
INST = re.compile(r'^\s*([0-9a-f]{6}):\t([0-9a-f ]+?)\s{2,}(\S.*?)\s*$')
HP = re.compile(r'0x([0-9a-f]{4,8})')
LITRE = re.compile(r'0x[0-9a-f]{4,8}')

SLOTS = [0x87e720, 0x87e724, 0x87e728, 0x87e72c, 0x87e730, 0x87e734, 0x87e738,
         0x87e73c, 0x87e740, 0x87e744, 0x87e748, 0x87e74c, 0x87e750, 0x87e754,
         0x87e758, 0x87e75c, 0x87e760, 0x87e764, 0x87e8a0]
NEG = [s + 0x1000 for s in SLOTS]
MIS = [s + 2 for s in SLOTS]
WSET = {}
for s in SLOTS + NEG + MIS:
    WSET['0x%x' % s] = s

entries = array.array('I')
hits = {}          # addr -> (bytes, ins, [matched va...])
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
        got = []
        for lit in LITRE.findall(ins):
            if lit in WSET:
                got.append(WSET[lit])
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
print('instructions=%d (R265=1392516)  boundary_entries=%d  hit_instructions=%d' %
      (ninsn, len(ENT), len(hits)))

print('\n=== 1 正测：19 个 0x87e7xx 槽/函数槽逐个 W/R/O ===')
pos = {}
for s in SLOTS:
    rows = rows_for(s)
    W = sum(1 for r in rows if r[4] == 'W')
    R = sum(1 for r in rows if r[4] == 'R')
    O = sum(1 for r in rows if r[4] == 'O')
    fns = sorted({r[3] for r in rows if r[3] is not None})
    pos[s] = (W, R, O, rows)
    print('\n-- 0x%x  W=%d R=%d O=%d  fns=%d %s' % (s, W, R, O, len(fns), ['%06x' % f for f in fns]))
    for a, byts, ins, f, c in rows:
        print('   %s %06x [%-22s] %-44s in %s' % (c, a, byts, ins, ('%06x' % f) if f else '?'))

print('\n=== 2 负控 A：19 槽整体 +0x1000（如实报，非 0 即为负控不成立，按实测登记）===')
negtot = 0
for s in NEG:
    rows = rows_for(s)
    W = sum(1 for r in rows if r[4] == 'W')
    R = sum(1 for r in rows if r[4] == 'R')
    negtot += len(rows)
    print('  0x%x  W=%d R=%d O=%d  sites=%s' %
          (s, W, R, sum(1 for r in rows if r[4] == 'O'), ['%06x' % r[0] for r in rows[:8]]))
print('  负控 A 命中总数 = %d' % negtot)

print('\n=== 3 负控 B：19 槽 +2（非对齐）===')
mistot = 0
for s in MIS:
    rows = rows_for(s)
    mistot += len(rows)
    if rows:
        print('  0x%x  sites=%s' % (s, ['%06x' % r[0] for r in rows[:6]]))
print('  负控 B 命中总数 = %d' % mistot)

print('\n=== 4 负控 C：随机 200 个 4 字节对齐地址在全文中的命中密度 ===')
random.seed(267)
# 从 hits 的全体指令地址里抽（用 hits 的键集作样本池不合适；改用全文地址抽样）
allsite = sorted(hits)
sample = [random.choice(allsite) for _ in range(200)]  # 占位，真正的随机地址见下
rand_va = [random.randrange(0x87e000, 0x880000) & 0xfffffffc for _ in range(200)]
cnt = {v: 0 for v in rand_va}
for a, (byts, ins, got) in hits.items():
    for v in got:
        if v in cnt:
            cnt[v] += 1
hitn = sum(1 for v in rand_va if cnt[v] > 0)
print('  随机 200 地址中 0x87e000..0x880000 区间被引用到的个数 = %d（密度 %.2f%%）'
      % (hitn, 100.0 * hitn / 200))
print('  19 个正测槽中至少 1 次引用的个数 = %d（密度 %.2f%%）'
      % (sum(1 for s in SLOTS if pos[s][3]), 100.0 * sum(1 for s in SLOTS if pos[s][3]) / len(SLOTS)))

print('\n=== 5 消费族复算（按 B 卡 site 集合，主会话重算 W/R 与族）===')
READERS = {}
for s in SLOTS:
    for a, byts, ins, f, c in pos[s][3]:
        if c == 'R' and f is not None:
            READERS.setdefault(f, set()).add(s)
print('  读取函数数=%d' % len(READERS))
groups = {}
for f, ss in sorted(READERS.items()):
    key = tuple(sorted(ss))
    groups.setdefault(key, []).append(f)
for key, fs in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    print('   set %-46s members=%2d %s' %
          (['0x%x' % x for x in key], len(fs), ['%06x' % x for x in fs]))
print('  最大族=%d' % max(len(v) for v in groups.values()))

print('\n=== 6 0x407020 / 0x407040 成对计数假设的调用面（全文立即数引用）===')
for t in (0x407020, 0x407040, 0x40a940, 0x40a950):
    sites = []
    for line in open(ASM, errors='replace'):
        m = INST.match(line)
        if not m:
            continue
        a = int(m.group(1), 16)
        ins = m.group(3).strip()
        if '0x%x' % t in ins and (ins.startswith('call') or ins.startswith('jmp') or ins.startswith('push')
                                  or ins.startswith('mov') or ins.startswith('lea')):
            sites.append((a, ins))
    print('  目标 0x%x 站点=%d %s' % (t, len(sites), [('%06x' % a) for a, i in sites[:12]]))

print('\n=== 7 0x87e738 的 5 个写点归属（含 0x4791f0 / 0x47951c / 0x479597 / 0x530c09 / 0x530c77）===')
for a, byts, ins, f, c in pos[0x87e738][3]:
    print('   %s %06x %-44s in %s' % (c, a, ins, ('%06x' % f) if f else '?'))
