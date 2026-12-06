#!/usr/bin/env python3
# R289-B-LOOKUP / cardB2.py  (exec, hy4)
# Single lean pass over _r281_lead/insn.tsv; no detail=True on whole .text.
import sys, struct, re, bisect
sys.path.insert(0, '_r287b')
from lib import rd, dis, r2o, sec_of

TSV = '_r281_lead/insn.tsv'
GLOBS = (0xb1d37c, 0xb1d384, 0xb1d388)
GSET = set(GLOBS)
CALL_TGT = '0x7514d0'

def d32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None

def cstr(va, n=96):
    b = rd(va, n)
    return b.split(b'\x00')[0].decode('latin1') if b else ''

def typename(vt):
    col = d32(vt - 4)
    if not col: return None
    td = d32(col + 0xc)
    if not td: return None
    s = rd(td + 8, 300)
    return s.split(b'\x00')[0].decode('latin1') if s else None

def show(va, size, label=''):
    print('\n---- %s @ %08x ----' % (label, va))
    for a, sz, mn, op in dis(va, size):
        print('  %08x  %-22s %-7s %s' % (a, ' '.join('%02x' % b for b in rd(a, sz)), mn, op))

# ==================== PASS 1 : one streaming read ====================
alladdrs = []
CALLS = []
GREF = []          # (addr, mn, op, glob)
GW21C = []         # stores to +0x21c
SRCSTR = []        # rows mentioning any of the three sound strings
for line in open(TSV, encoding='latin1'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 4: continue
    a = int(f[0], 16); mn = f[2]; op = f[3]
    alladdrs.append(a)
    if mn == 'call' and op.strip() == CALL_TGT:
        CALLS.append(a)
    for g in GLOBS:
        if ('0x%x' % g) in op:
            GREF.append((a, mn, op, g))
    if '+ 0x21c]' in op:
        GW21C.append((a, mn, op))
    for s in (0x83a9a4, 0x83a994, 0x83a980):
        if ('0x%x' % s) in op:
            SRCSTR.append((a, mn, op, s))

alladdrs.sort()
# windows around call sites (for post-call classification)
CALLWIN = set()
for a in CALLS:
    for d in range(-4, 0x48): CALLWIN.add(a + d)
WIN = CALLWIN | set(x[0] for x in GREF) | set(x[0] for x in GW21C) | set(x[0] for x in SRCSTR)

# ==================== PASS 2 : only windowed rows ====================
A = {}
for line in open(TSV, encoding='latin1'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 4: continue
    a = int(f[0], 16)
    if a in WIN: A[a] = (f[2], f[3])

def nextk(a, k):
    out = []; cur = a
    i = bisect.bisect_left(alladdrs, cur)
    while len(out) < k and i < len(alladdrs):
        na = alladdrs[i]; i += 1
        if na <= a: continue
        if na in A: out.append((na,) + A[na])
        if na > a + 0x60: break
    return out

def prevk(a, k):
    out = []; cur = a
    i = bisect.bisect_left(alladdrs, cur) - 1
    while len(out) < k and i >= 0:
        pa = alladdrs[i]; i -= 1
        if pa in A: out.append((pa,) + A[pa])
    return list(reversed(out))

def prevret(a):
    i = bisect.bisect_left(alladdrs, a) - 1
    while i >= 0:
        pa = alladdrs[i]; i -= 1
        if pa in A and A[pa][0] == 'ret': return pa
    return None

def nextret(a):
    i = bisect.bisect_right(alladdrs, a)
    while i < len(alladdrs):
        pa = alladdrs[i]; i += 1
        if pa in A and A[pa][0] == 'ret': return pa
    return None

print('=' * 76)
print('R289-B-LOOKUP / cardB2 : PASS1 rows=%d calls=%d globrefs=%d +21c=%d strrefs=%d'
      % (len(alladdrs), len(CALLS), len(GREF), len(GW21C), len(SRCSTR)))
print('=' * 76)

# ---------- ITEM 1 : 0x7514d0 body to first ret ----------
print('\n########## ITEM1 : 0x7514d0 full body to first ret ##########')
n = 0
for a, sz, mn, op in dis(0x7514d0, 0x400):
    print('  %08x  %-22s %-7s %s' % (a, ' '.join('%02x' % b for b in rd(a, sz)), mn, op))
    n += 1
    if mn == 'ret': break
print('  [insn count=%d]' % n)

# ---------- ITEM 2 : global write sites ----------
print('\n########## ITEM2 : write sites of 0xb1d37c / 0xb1d384 / 0xb1d388 ##########')
for g in GLOBS:
    rows = [r for r in GREF if r[3] == g]
    writes = []
    reads = []
    for a, mn, op, _ in rows:
        tok = '0x%x' % g
        # determine side of comma
        if ',' in op:
            dl, dr = op.split(',', 1)
        else:
            dl, dr = op, ''
        side = 'DST' if tok in dl else ('SRC' if tok in dr else '?')
        rmw = mn in ('add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'shl', 'shr')
        if side == 'DST' or rmw:
            writes.append((a, mn, op, side, rmw))
        else:
            reads.append((a, mn, op))
    print('\n  global %08x : total refs=%d  writes/RMW=%d  reads=%d  raw32=%s sec=%s'
          % (g, len(rows), len(writes), len(reads), (d32(g), ), sec_of(g)))
    for a, mn, op, side, rmw in writes:
        pr = prevret(a); nx = nextret(a)
        print('    W %08x  %-7s %-46s side=%s rmw=%s  fn~[%08x..%08x]'
              % (a, mn, op, side, rmw, (pr or 0) + 1, nx or 0))
    for a, mn, op in reads[:14]:
        print('    R %08x  %-7s %s' % (a, mn, op))
    if len(reads) > 14: print('    ... %d more reads' % (len(reads) - 14))

# ---------- ITEM 3 : subfunctions ----------
print('\n########## ITEM3a : 0x405170 first 25 ##########')
n = 0
for a, sz, mn, op in dis(0x405170, 0x200):
    print('  %08x  %-22s %-7s %s' % (a, ' '.join('%02x' % b for b in rd(a, sz)), mn, op))
    n += 1
    if n >= 25: break
print('\n########## ITEM3b : 0x7c8d20 first 25 (ASCII-fold check) ##########')
n = 0
for a, sz, mn, op in dis(0x7c8d20, 0x200):
    print('  %08x  %-22s %-7s %s' % (a, ' '.join('%02x' % b for b in rd(a, sz)), mn, op))
    n += 1
    if n >= 25: break

# ---------- ITEM 4 : 0x669a3f context + three sound strings ----------
print('\n########## ITEM4a : strings at 0x83a9a4 / 0x83a994 / 0x83a980 ##########')
for s in (0x83a9a4, 0x83a994, 0x83a980):
    print('  %08x sec=%-5s str=%r raw=%s' % (s, sec_of(s), cstr(s), rd(s, 24).hex()))
print('\n########## ITEM4b : TSV rows referencing those strings ##########')
for a, mn, op, s in SRCSTR:
    print('  %08x (0x%x) %-7s %s' % (a, s, mn, op))
print('\n########## ITEM4c : disasm 0x6699c0 .. 0x669a80 (covers 0x669a3f) ##########')
show(0x6699c0, 0xc0, '0x6699c0+0xc0')

# ---------- ITEM 5 : vtable writes in enclosing function + RTTI ----------
print('\n########## ITEM5 : vtable writes in function containing 0x669a54 ##########')
F0 = (prevret(0x669a54) or 0) + 1
F1 = nextret(0x669a54) or 0x669b00
print('  approx function range: [%08x .. %08x]' % (F0, F1))
vcre = re.compile(r'dword ptr \[[^\]]+\],\s*(0x7[e-f][0-9a-f]{4})', re.I)
VP = []
for a in alladdrs:
    if not (F0 <= a <= F1): continue
    if a not in A: continue
    mn, op = A[a]
    m = vcre.search(op)
    if mn == 'mov' and m:
        VP.append((a, int(m.group(1), 16), op))
print('  vptr writes found: %d' % len(VP))
for a, v, op in VP:
    print('    %08x  const=%08x  %-46s  RTTI=%s' % (a, v, op, typename(v)))
# widen: any 0x7e/0x7f const store in a slightly bigger window (constructor may be split)
print('  --- widened window 0x669800..0x669c00, any [reg],0x7e/0x7f const ---')
for a in alladdrs:
    if not (0x669800 <= a <= 0x669c00): continue
    if a not in A: continue
    mn, op = A[a]
    m = re.search(r'\[[^\]]+\],\s*(0x7[ef][0-9a-f]{4})', op, re.I)
    if mn == 'mov' and m:
        v = int(m.group(1), 16)
        print('    %08x  %08x  %-46s  RTTI=%s' % (a, v, op, typename(v)))
# ecx/esi provenance around calls to 0x528a10
print('  --- 0x528a10 call sites in window + prior 6 insns ---')
for a in alladdrs:
    if not (0x669800 <= a <= 0x669c00): continue
    if a not in A: continue
    mn, op = A[a]
    if mn == 'call' and '0x528a10' in op:
        print('    CALL %08x %s' % (a, op))
        for p, pm, po in prevk(a, 7):
            print('       %08x %-7s %s' % (p, pm, po))

# ---------- ITEM 6 : counter-control on 162 call sites ----------
print('\n########## ITEM6 : post-call use of 0x7514d0 return (eax) ##########')
cats = {'DEREF_BASE': [], 'CMP': [], 'STORE_FIELD': [], 'INDEX_SCALE': [], 'PASS_THRU': [], 'OTHER': []}
for a in CALLS:
    nx = nextk(a, 6)
    tag = 'OTHER'; ev = None
    for na, nm, no in nx:
        if nm in ('ret',): break
        # eax used directly as memory base
        if re.search(r'\[eax(?:\+|\*|\])', no):
            if re.search(r'eax\s*\*\s*[248]', no): tag = 'INDEX_SCALE'
            else: tag = 'DEREF_BASE'
            ev = (na, nm, no); break
        # cmp/test eax
        if nm in ('cmp', 'test') and re.search(r'(^|,)\s*eax\b', no):
            tag = 'CMP'; ev = (na, nm, no); break
        # mov reg, eax -> track
        mm = re.match(r'^(e(?:ax|bx|cx|dx|si|di|bp|sp)),\s*eax$', no)
        if nm == 'mov' and mm:
            reg = mm.group(1)
            used = 'DEREF_BASE'
            for na2, nm2, no2 in nx:
                if na2 <= na: continue
                if nm2 in ('ret', 'call'): break
                if re.search(r'\[' + reg + r'(?:\+|\*|\])', no2):
                    if re.search(reg + r'\s*\*\s*[248]', no2): used = 'INDEX_SCALE'
                    break
                if re.match(r'^' + reg + r',', no2) and nm2 in ('mov', 'lea', 'add', 'sub', 'xor', 'pop', 'and', 'or'):
                    used = 'PASS_THRU'; break
            tag = used; ev = (na, nm, no); break
        # eax stored into memory field
        dm = re.match(r'^(dword|word|byte) ptr \[[^\]]+\],\s*eax$', no)
        if nm == 'mov' and dm:
            tag = 'STORE_FIELD'; ev = (na, nm, no); break
        # push eax / hand-off
        if nm == 'push' and no.strip() == 'eax':
            tag = 'PASS_THRU'; ev = (na, nm, no); break
        if re.match(r'^eax\s*,', no): break  # eax redefined before use
    cats[tag].append((a, ev))

print('  total call sites = %d' % len(CALLS))
for k in cats:
    print('  %-12s %d' % (k, len(cats[k])))
for k in ('DEREF_BASE', 'CMP', 'STORE_FIELD', 'INDEX_SCALE', 'PASS_THRU'):
    print('\n  --- %s samples ---' % k)
    for a, ev in cats[k][:12]:
        print('    %08x  %s' % (a, ('%08x %s %s' % ev) if ev else ''))

# ---------- cross-check: all direct call sites list ----------
print('\n########## ITEM6b : all %d direct call addresses ##########' % len(CALLS))
print('  ' + ' '.join('%08x' % a for a in CALLS))
print('\nDONE')
