#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D_probe：一次性探明 D_audit 第一遍暴露的 6 处疑点。只读。"""
import sys, bisect, re
from array import array
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r279')
from n_util import rd, u32, u8, dis, sec_of, SECS
import capstone

TSV = ROOT + '/_r281/insn2.tsv'
addrs = array('I')
recs = []
rets = []
jmps = []
calls = {}
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        a = int(p[0], 16)
        addrs.append(a)
        recs.append((a, p[1], p[2], p[3]))

# 边界
bnd = []
for a, bs, mn, op in recs:
    if mn in ('ret', 'retf', 'jmp') and (mn != 'jmp' or op.startswith('0x')):
        nxt = a + len(bs) // 2
        k = 0
        while True:
            b = rd(nxt, 1)
            if b and b[0] in (0x90, 0xcc):
                nxt += 1
                k += 1
            else:
                break
        if k > 0:
            bnd.append(nxt)
bnd = sorted(set(bnd))


def show(lo, hi, limit=200):
    n = 0
    for a, bs, mn, op in recs:
        if lo <= a < hi:
            print('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
            n += 1
            if n >= limit:
                print('  ...(截断)')
                return


print('=== A. 0x52ba60 所属函数真实范围 / ret 全表 ===')
print('边界 in [0x52b800,0x52cc00]:', [hex(b) for b in bnd if 0x52b800 <= b < 0x52cc00])
i = bisect.bisect_right(bnd, 0x52ba60) - 1
lo = bnd[i]
j = bisect.bisect_right(bnd, lo)
hi_b = bnd[j] if j < len(bnd) else None
print('fstart(0x52ba60)=%#x  next boundary=%s' % (lo, hex(hi_b) if hi_b else None))
r = [(a, len(bs) // 2, mn) for a, bs, mn, op in recs if 0x52ba60 <= a < (hi_b or 0x52cb60) and mn in ('ret', 'retf')]
print('该体内 ret 共 %d: %s' % (len(r), ' / '.join('%x' % x[0] for x in r)))
print('0x52c9c3 之后到 0x52cb60 的指令:')
show(0x52c9c0, 0x52cb60, 60)
print('0x52cb50 前后:', show(0x52cb40, 0x52cb70, 20))

print()
print('=== B. 0x6bb99b 真实入口 / 0x6be176 前后 / 边界表 ===')
print('边界 in [0x6bb000,0x6bf000]:', [hex(b) for b in bnd if 0x6bb000 <= b < 0x6bf000])
r = [(a, mn) for a, bs, mn, op in recs if 0x6bb99b <= a < 0x6bf000 and mn in ('ret', 'retf')]
print('rets in [0x6bb99b,0x6bf000):', ['%x' % a for a, _ in r])
print('0x6be160..0x6be1a0:')
show(0x6be160, 0x6be1a0, 40)
print('0x6bec30..0x6bec60:')
show(0x6bec30, 0x6bec60, 40)
print('0x6bb98a..0x6bb9b0:')
show(0x6bb98a, 0x6bb9b0, 20)

print()
print('=== C. 0x48ccc0 前驱字节 / 0x48ccd4 起判定序列 ===')
print('raw 0x48cca0..0x48ccc8 =', rd(0x48cca0, 0x28).hex())
show(0x48ccb0, 0x48ccd0, 20)
print('0x48ccd4..0x48cd00:')
show(0x48ccd4, 0x48cd00, 30)
print('0x48cd80..0x48cda0:')
show(0x48cd80, 0x48cda0, 20)
print('0x48cfb8..0x48cfd0:')
show(0x48cfb8, 0x48cfd0, 20)

print()
print('=== D. P9：0x69a3b0 的调用点 / 0x1bc 分配 / 偏移0 写法 ===')
print('call 0x69a3b0 站点:', [hex(a) for a, bs, mn, op in recs if mn.startswith('call') and op == '0x69a3b0'])
print('push 0x1bc 全镜像:', [hex(a) for a, bs, mn, op in recs if mn == 'push' and op == '0x1bc'])
print('mov/lea 提及 0x1bc 全镜像:', [hex(a) for a, bs, mn, op in recs if '0x1bc' in op and mn != 'push'][:20])
print('0x699c60..0x699d00（0x1bc 对象分配上下文）:')
show(0x699c60, 0x699d00, 40)
# ctor 全体的 vptr 常量写
i = bisect.bisect_right(bnd, 0x69a3b0) - 1
lo = bnd[i]
j = bisect.bisect_right(bnd, lo)
hi_b = bnd[j] if j < len(bnd) else None
print('fstart(0x69a3b0)=%#x next=%s' % (lo, hex(hi_b) if hi_b else None))
body = [(a, bs, mn, op) for a, bs, mn, op in recs if 0x69a3b0 <= a < (hi_b or 0x69a3b0 + 0x1000)]
print('ctor 体指令数 =', len(body), ' 末尾:', ['%x %s %s' % (a, m, o) for a, bs, m, o in body[-4:]])
print('ctor 体内 .rdata 常量(疑似 vptr)写入:')
for a, bs, mn, op in body:
    for m in re.finditer(r'0x(7e|7f|80|81)([0-9a-f]{4})', op):
        v = int(m.group(0), 16)
        if 0x7e1000 <= v <= 0x811074 and mn in ('mov', 'lea'):
            print('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
print('ctor 体内所有对 [ebx] / [ebx+0] 的写:')
for a, bs, mn, op in body:
    o = op.replace(' ', '')
    if mn in ('mov', 'and', 'or') and (o.startswith('wordptr[ebx],') or o.startswith('dwordptr[ebx],') or o.startswith('byteptr[ebx],')):
        print('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
print('ctor 体内 mov word/dword ptr [..], 0 的前 12 条:')
k = 0
for a, bs, mn, op in body:
    if mn in ('mov', 'and') and ',0' in op.replace(' ', '') and 'ptr' in op:
        print('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
        k += 1
        if k >= 12:
            break
print('0x69a3b0..0x69a3f0 全文:')
show(0x69a3b0, 0x69a410, 40)

print()
print('=== E. P7/P8 数据流：0x884dc4/0x884dd0/0x884dd4 引用 ===')
for va in (0x884dc4, 0x884dd0, 0x884dd4, 0x884dc8):
    print('%#08x ->' % va, ['%x %s %s' % (a, m, o) for a, bs, m, o in recs if ('%#x' % va) in o or ('0x%x' % va) in o])
print('0x7f12d4 / 0x7f1274 RTTI:')
for vt in (0x7f12d4, 0x7f1274):
    col = u32(vt - 4)
    td = u32(col + 12) if col else None
    print('  %#x COL=%s TD=%s' % (vt, hex(col) if col else None, hex(td) if td else None))
    if td:
        for base in (td, td + 0x400000):
            b = rd(base + 8, 64)
            if b:
                s = b.split(b'\0')[0]
                if s.startswith(b'.'):
                    print('     name=%r' % s.decode('latin1'))
print('0x69a1f0 体内 .rdata 常量写:')
i = bisect.bisect_right(bnd, 0x69a1f0) - 1
lo = bnd[i]
j = bisect.bisect_right(bnd, lo)
hi_b = bnd[j] if j < len(bnd) else None
body = [(a, bs, mn, op) for a, bs, mn, op in recs if 0x69a1f0 <= a < (hi_b or 0x69a1f0 + 0x2000)]
print('dtor 体范围 %#x..%s 指令数=%d' % (lo, hex(hi_b) if hi_b else None, len(body)))
for a, bs, mn, op in body:
    for m in re.finditer(r'0x(7e|7f|80|81)([0-9a-f]{4})', op):
        v = int(m.group(0), 16)
        if 0x7e1000 <= v <= 0x811074 and mn == 'mov':
            print('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))
print('dtor 体内 lea [x+0x1a4]:')
for a, bs, mn, op in body:
    if mn == 'lea' and '0x1a4' in op:
        print('  %#08x  %-20s %-8s %s' % (a, bs, mn, op))

print()
print('=== F. SEH 序言探测（capstone 逐点 24B）===')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for va in (0x6be176, 0x52ba60, 0x52c580, 0x4068e0, 0x48ccc0, 0x6bb99b, 0x6bb9a0):
    ins = list(MD.disasm(rd(va, 24), va))[:4]
    print('  %#08x: %s' % (va, ' | '.join('%s %s' % (i.mnemonic, i.op_str) for i in ins)))
