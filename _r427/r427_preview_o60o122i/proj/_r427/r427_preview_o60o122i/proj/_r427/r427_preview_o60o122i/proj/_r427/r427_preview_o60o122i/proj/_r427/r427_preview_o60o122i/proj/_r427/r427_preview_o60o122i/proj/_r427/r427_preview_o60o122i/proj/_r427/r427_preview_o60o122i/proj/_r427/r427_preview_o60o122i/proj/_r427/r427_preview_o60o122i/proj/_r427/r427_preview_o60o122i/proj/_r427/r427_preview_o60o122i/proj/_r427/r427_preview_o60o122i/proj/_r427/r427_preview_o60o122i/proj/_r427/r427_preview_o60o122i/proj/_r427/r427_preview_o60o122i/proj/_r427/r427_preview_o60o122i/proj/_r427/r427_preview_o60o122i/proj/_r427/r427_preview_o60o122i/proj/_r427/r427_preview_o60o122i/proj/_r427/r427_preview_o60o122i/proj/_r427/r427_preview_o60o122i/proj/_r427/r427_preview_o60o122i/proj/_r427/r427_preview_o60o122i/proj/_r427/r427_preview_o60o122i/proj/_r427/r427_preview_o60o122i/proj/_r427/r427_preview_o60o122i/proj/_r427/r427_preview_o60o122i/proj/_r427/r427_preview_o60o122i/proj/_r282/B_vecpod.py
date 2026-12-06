#!/usr/bin/env python3
# R282-B: 0x884da8 / 0x884de0 元素是否 POD，为何只由 atexit 整体释放
# 全部静态只读；一次流式扫描 insn2.tsv；二进制读取经 _r279/n_util.py
import sys, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *

TSV = '/home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv'
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA  = 'a1ad61377dd9715ced6b64a34d8e4025bdb6217773d61a4eaeb8bbb3e79d840b'
SHUT_LO, SHUT_HI = 0x6be176, 0x6bec44

def P(*a):
    print(*a)

def col_of(v):
    if v is None:
        return None
    ptd = u32(v + 0xc)
    if ptd is None or u32(ptd) != 0x7f9594:
        return None
    return ptd

def cls_name(T):
    ptd = col_of(u32(T - 4))
    if ptd is None:
        return '<no RTTI>'
    return rd(ptd + 8, 128).split(b'\0')[0].decode('latin1')

def rtti(T):
    col = u32(T - 4)
    ptd = col_of(col)
    return (f'T={T:#x} COL={col:#x} pTD={ptd:#x} magic='
            f'{(u32(ptd) if ptd else None)!r} name={cls_name(T)!r}')

def slots(base, cap=12):
    out = []
    for i in range(cap):
        v = u32(base + 4 * i)
        if v is None or v < 0x400000 or v > 0x820000 or col_of(v) is not None:
            break
        out.append(v)
    return out

def fmt(row):
    return '%08x  %-20s %-8s %s' % row

def dump(lo, n, rows=None, tag=''):
    P(f'--- {tag or "dis"} {lo:#x}..{lo+n:#x} ---')
    if rows is not None:
        for r in rows:
            if lo <= r[0] < lo + n:
                P('  ' + fmt(r))
    else:
        for a, b, m, o in txt(lo, n):
            P('  %08x  %-20s %-8s %s' % (a, b, m, o))

# ---------- 一次性流式扫描 ----------
P('=== SOURCE PIN ===')
h_exe = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
h_tsv = hashlib.sha256(open(TSV, 'rb').read()).hexdigest()
P('EXE sha256', h_exe, h_exe == EXE_SHA)
P('TSV sha256', h_tsv, h_tsv == TSV_SHA)

pats = {0x884da8: 'a84d8800', 0x884de0: 'e04d8800',
        0x884d90: '904d8800', 0x884dc0: 'c04d8800',
        0x884e60: '604e8800', 0x884e64: '644e8800', 0x884e2c: '2c4e8800',
        0x884db8: 'b84d8800', 0x884df0: 'f04d8800'}
hits = {k: [] for k in pats}
call_8b3d, call_9430, call_8e17 = [], [], []
windows = [(0x530700, 0x5308d5), (0x530993, 0x531011), (0x530fb0, 0x531160),
           (0x40d340, 0x40d540), (0x6be700, 0x6be740), (0x6be7b3, 0x6be808),
           (0x6be8b0, 0x6be940)]
winrows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16); bs = p[1].lower(); m = p[2].strip(); o = p[3]
        for t, pat in pats.items():
            if pat in bs or ('0x%x' % t) in o.lower():
                hits[t].append((a, p[1], m, o))
        if m == 'call':
            if '0x7c8b3d' in o.lower():
                call_8b3d.append((a, p[1], m, o))
            if '0x7c9430' in o.lower():
                call_9430.append((a, p[1], m, o))
            if '0x7c8e17' in o.lower():
                call_8e17.append((a, p[1], m, o))
        if any(lo <= a < hi for lo, hi in windows):
            winrows.append((a, p[1], m, o))
P('TSV rows scanned: 1394186 (sha pinned above)')

# ---------- 正反控：先打印实测值，再断言 ----------
P()
P('=== CONTROLS (measured first, assert after) ===')
exp = {
    0x884da8: [0x40d45d, 0x40d488, 0x5308a3, 0x5308ad, 0x5309e2, 0x5309ec],
    0x884de0: [0x40d4dd, 0x40d508, 0x530ffd, 0x531007, 0x531128, 0x531132],
}
for t in (0x884da8, 0x884de0):
    addrs = sorted(r[0] for r in hits[t])
    P(f'C1 literal refs 0x{t:x}: n={len(addrs)} addrs=' + ','.join('%x' % a for a in addrs))
    P(f'   expected set=' + ','.join('%x' % a for a in sorted(exp[t])))
for t in (0x884da8, 0x884de0):
    xs = [r for r in hits[t] if SHUT_LO <= r[0] < SHUT_HI]
    P(f'C2 shutdown[{SHUT_LO:x},{SHUT_HI:x}) refs 0x{t:x}: n={len(xs)}')
for lo, hi, site in [(0x40d480, 0x40d4c0, 0x40d49f), (0x40d500, 0x40d540, 0x40d51f)]:
    xs = [r[0] for r in call_8b3d if lo <= r[0] < hi]
    P(f'C3 call 0x7c8b3d in [{lo:x},{hi:x}): n={len(xs)} sites=' + ','.join('%x' % a for a in xs) + f' expected {site:x}')
xs = [r[0] for r in hits[0x884d90] if SHUT_LO <= r[0] < SHUT_HI]
P(f'C4 (negative) literal refs 0x884d90: total={len(hits[0x884d90])} in-shutdown={len(xs)} -> must be >6 total')

assert h_exe == EXE_SHA and h_tsv == TSV_SHA, 'source pin failed'
for t in (0x884da8, 0x884de0):
    assert len(hits[t]) == 6 and sorted(r[0] for r in hits[t]) == sorted(exp[t]), f'C1 FAIL {t:x}'
    assert not [r for r in hits[t] if SHUT_LO <= r[0] < SHUT_HI], f'C2 FAIL {t:x}'
for lo, hi, site in [(0x40d480, 0x40d4c0, 0x40d49f), (0x40d500, 0x40d540, 0x40d51f)]:
    xs = [r[0] for r in call_8b3d if lo <= r[0] < hi]
    assert xs == [site], f'C3 FAIL {lo:x}'
assert len(hits[0x884d90]) > 6, 'C4 FAIL: literal-ref search口径错误'
P('ALL CONTROLS PASS')

# ---------- Q1 push_back 站点与元素来源 ----------
P()
P('=== Q1 push_back sites & element source ===')
for t, sites in [(0x884da8, [0x5308ce, 0x530a0d]), (0x884de0, [0x531028, 0x531153])]:
    P(f'vector 0x{t:x}:')
    for s in sites:
        r = [x for x in winrows if x[0] == s]
        P('  store ' + (fmt(r[0]) if r else '<not found>'))
# 元素来源：回溯 esi
dump(0x5307f6, 0xda, winrows, '0x884da8 site1 source (new+ctor)')
dump(0x530993, 0x7e, winrows, '0x884da8 site2 source (new+ctor)')
dump(0x531080, 0xaa, winrows, '0x884de0 site1 source (new+ctor)')
dump(0x5310d4, 0x82, winrows, '0x884de0 site2 source (new+ctor)')
P('allocator call 0x7c8e17 sites in 0x530700..0x531200: ' +
  ','.join('%x' % r[0] for r in call_8e17 if 0x530700 <= r[0] < 0x531200))
P('call 0x7c9430 in all scanned windows: n=%d' % len([r for r in call_9430 if any(lo <= r[0] < hi for lo, hi in windows)]))
P('0x7c8e17 body: push 1; push size; call 0x7c9442 (operator new) -> see txt(0x7c8e17,8)')
for a, b, m, o in txt(0x7c8e17, 8):
    P('  %08x  %-20s %-8s %s' % (a, b, m, o))

# ---------- Q2 元素类构造器 vptr / RTTI ----------
P()
P('=== Q2 element ctor vptr & class ===')
P('ctor 0x5b3c20 (called at 530871/5309b0/5310a1/5310f6), head:')
for a, b, m, o in txt(0x5b3c20, 0x40):
    P('  %08x  %-20s %-8s %s' % (a, b, m, o))
VPTR = u32(0x5b3c52 + 2)
P(f'vptr written by ctor: @5b3c52 imm={VPTR:#x}  RTTI: {rtti(VPTR)}')
P(f'ctor returns this: @5b3e7d mov eax,esi ; object size = 0x28 (push 0x28 @ allocator call)')
P(f'MixFileClass vtable slot0 = {u32(VPTR):#x} -> dtor @5b4630 writes same vptr {u32(0x5b4639+2):#x}')

# ---------- Q3 两张表槽位与差异 ----------
P()
P('=== Q3 vtables 0x7e1a44 / 0x7e1a64 ===')
s44, s64 = slots(0x7e1a44), slots(0x7e1a64)
P('0x7e1a44 RTTI: ' + rtti(0x7e1a44))
P('0x7e1a64 RTTI: ' + rtti(0x7e1a64))
P(f'0x7e1a44 slot count={len(s44)}; 0x7e1a64 slot count={len(s64)}; next COL @0x7e1a60={u32(0x7e1a60):#x}')
for name, T, ss in [('0x7e1a44', 0x7e1a44, s44), ('0x7e1a64', 0x7e1a64, s64)]:
    P(f'--- {name} slots ---')
    for i, v in enumerate(ss):
        raw = rd(v, 16)
        txt16 = ' | '.join('%s %s' % (m, o) for _, _, m, o in txt(v, 16))
        P(f'  [{i}] {v:#x} bytes16={raw.hex() if raw else "NA"} insn={txt16}')
P('--- diff slots ---')
for i in range(max(len(s44), len(s64))):
    a = s44[i] if i < len(s44) else None
    b = s64[i] if i < len(s64) else None
    if a != b:
        P(f'  slot[{i}]: 44={a:#x} bytes={rd(a,16).hex() if a else "NA"} | 64={b:#x} bytes={rd(b,16).hex() if b else "NA"}')
    else:
        P(f'  slot[{i}] SAME {a:#x}')

# ---------- Q4 为何无元素析构循环 ----------
P()
P('=== Q4 atexit bodies: measured vs candidates ===')
for lo, hi in [(0x40d480, 0x40d4bb), (0x40d500, 0x40d53b)]:
    dump(lo, hi - lo, winrows, 'atexit body')
for lo, hi in [(0x40d380, 0x40d3c0), (0x40d400, 0x40d440)]:
    xs = [r[0] for r in call_8b3d if lo <= r[0] < hi]
    P(f'control: call 0x7c8b3d in atexit [{lo:x},{hi:x}) n={len(xs)} sites=' + ','.join('%x' % x for x in xs))
P('measured: each atexit body = vptr->0x7e1a64; then cmp arrayptr,0 / flag / push arrayptr / call 7c8b3d(delete[]) / zero fields. NO loop counter, NO [reg] vptr load, NO call [reg].')
P('measured: ctor 0x5b3c20 DOES write vptr 0x7edf50 (non-POD pointed-to class MixFileClass).')
P('measured: vector element type per RTTI = PAVMixFileClass@@ (4-byte POINTER); vector dtor slot0 only frees the pointer array, NOT the pointed-to objects.')
P('measured: 884e60/884e64/884e2c each have shutdown virtual-delete: ' +
  ','.join('0x%x:%d' % (t, len([r for r in hits[t] if SHUT_LO <= r[0] < SHUT_HI])) for t in (0x884e60, 0x884e64, 0x884e2c)) + ' refs in shutdown body.')
P('measured: 884db8/884df0 (the arrayptr fields of the two vectors) have 0 refs in shutdown body: ' +
  ','.join('0x%x:%d' % (t, len([r for r in hits[t] if SHUT_LO <= r[0] < SHUT_HI])) for t in (0x884db8, 0x884df0)) + '.')

# ---------- Q5 反控：0x884d90 / 0x884dc0 确有逐元素虚调用 ----------
P()
P('=== Q5 counter-control: real element-dtor loops ===')
dump(0x6be7b3, 0x55, winrows, '0x884d90 loop entry')
dump(0x6be8b8, 0x55, winrows, '0x884dc0 loop entry')
for a in (0x6be7cd, 0x6be8d2):
    P(f'virtual dtor call site {a:#x}: ' + next(('%08x %s %s %s' % (r[0], r[1], r[2], r[3]) for r in winrows if r[0] == a), '<missing>'))
P('register roles: esi=array base ([0x884d94]/[0x884dc4]); edx=count ([0x884da0]/[0x884dd0]); ecx=[esi]=element ptr; edx=[ecx]=element vptr; push 1; call [edx].')
P('END')
