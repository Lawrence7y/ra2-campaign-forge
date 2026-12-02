#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293-C audit stage 3: fixes + remaining checks.

- correct write-detection (first operand is a memory destination)
- instruction-byte-length based padding check
- full body dumps incl. slot1 (positive control)
- mov reg, 0xabfda0 followed by [reg+0x28] write window scan
- .rdata double decode for 0x7eed08 / 0x7eed10
- RTTI names for COL 0x806f28 and 0x806f58
"""
import re
import pefile

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
IB = 0x400000
OUT = '_r293/audit/audit3.txt'
L = []
def e(s=''):
    L.append(s)

pe = pefile.PE(EXE, fast_load=True)
def pb(va, n):
    return pe.get_data(va - IB, n)
def dq(va):
    b = pb(va, 8)
    return int.from_bytes(b, 'little'), sum(b[i] << (8 * i) for i in range(8)), b.hex()
import struct
def dbl(va):
    return struct.unpack('<d', pb(va, 8))[0]

TOK = re.compile(r'0x([0-9a-fA-F]+)')
def toks(op):
    return [int(x, 16) for x in TOK.findall(op)]

ARITH = {'mov', 'movzx', 'movsx', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec',
         'shl', 'shr', 'sar', 'sal', 'neg', 'not', 'xchg', 'cmpxchg', 'bts', 'btr',
         'btc', 'imul', 'test', 'lea'}
FSTORE = {'fst', 'fstp', 'fist', 'fistp', 'fisttp', 'fbstp'}
SIMDFS = {'movsd', 'movss', 'movaps', 'movups', 'movdqa', 'movdqu'}

def is_store(mn, op):
    m = mn.lower()
    f = op.split(',')[0].strip()
    mem = '[' in f
    if m in FSTORE:
        return mem
    if m.startswith('stos') or m in ('movsb', 'movsw', 'movsq'):
        return True
    if m in SIMDFS or m in ARITH:
        return mem and m != 'lea' and m != 'test'
    return False

WINDOWS = [(0x5d8000, 0x5d8a00), (0x5d58c0, 0x5d5930), (0x5d5a00, 0x5d5c00),
           (0x7c8b3d, 0x7c8b48)]
rows = {}
seq_all = []     # only rows inside WINDOWS, ordered
n = 0
REG28 = re.compile(r'\[\s*(e[abcds]x|e[sd]i|ebp)\s*\+\s*0x28\s*\]', re.I)
movbase = []     # (addr, reg)
mov28 = []       # (addr, mnem, op)
with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for lineno, line in enumerate(fh, 1):
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        n += 1
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        b, mn, op = p[1], p[2], p[3]
        if any(lo <= a <= hi for lo, hi in WINDOWS):
            rows[a] = (lineno, b, mn, op)
            seq_all.append((a, b, mn, op))
        tk = toks(op)
        if 0xabfda0 in tk:
            mm = re.fullmatch(r'(e[abcds]x|e[sd]i|ebp)\s*,\s*0xabfda0', op.strip())
            if mm:
                movbase.append((a, mm.group(1).lower()))
        if REG28.search(op):
            mov28.append((a, mn, op, is_store(mn, op)))

e('===== C1 corrected this-field write/read sets (strict: memory destination) =====')
SLOTS = [('slot0', 0x5d8900), ('slot1', 0x5d8550), ('slot2', 0x5d8730),
         ('slot3', 0x5d8110), ('slot4', 0x5d87e0), ('slot5', 0x5d8140),
         ('slot6', 0x5d8160)]

def body(start):
    keys = sorted(k for k in rows if k >= start)
    seq = []
    for a in keys:
        r = rows[a]
        if r[2] in ('nop', 'int3'):
            break
        seq.append((a,) + r)
        if len(seq) >= 400:
            break
    idxs = [i for i, r in enumerate(seq) if r[3] == 'ret']
    if not idxs:
        return seq, None
    return seq[:idxs[-1] + 1], idxs

BODIES = {}
for nm, st in SLOTS:
    s, idxs = body(st)
    BODIES[nm] = s
    w, r = {}, {}
    for a, ln, b, mn, op in s:
        f = op.split(',')[0].strip()
        stq = is_store(mn, op)
        for mm in re.finditer(r'\[\s*(e[abcds]x|e[sd]i|ebp)\s*(?:\+\s*(0x[0-9a-fA-F]+|\d+))?\s*\]', op):
            reg = mm.group(1).lower()
            if reg not in ('ecx', 'esi', 'edi'):
                continue
            off = int(mm.group(2), 0) if mm.group(2) else 0
            is_w = stq and ('[' in f) and (reg in f)
            (w if is_w else r).setdefault(off, []).append((hex(a), mn, op.strip()))
    nxt = s[-1][0] + len(bytes.fromhex(s[-1][2])) if s else None
    pad = rows.get(nxt)
    e('%s 0x%x insns=%d rets=%d  W=%s  R=%s' %
      (nm, st, len(s), len(idxs),
       sorted('+0x%x' % k for k in w), sorted('+0x%x' % k for k in r)))
    for k in sorted(w):
        for x in w[k]:
            e('     W +0x%-2x 0x%s %-6s %s' % (k, x[0][2:], x[1], x[2]))
    e('     byte-length next addr=0x%x -> %s' % (nxt, (pad[2] if pad else 'not-in-window')))
e('')
e('positive-control first-ret vs last-ret (count of insns before the first ret):')
for nm, st in SLOTS:
    s, idxs = body(st)
    if len(idxs) > 1:
        e('   %s: first-ret body=%d rets=%d ; last-ret body=%d rets=%d' %
          (nm, idxs[0] + 1, 1, len(s), len(idxs)))
e('')

e('===== C2 full body dump of slot1 positive control 0x5d8550 =====')
for a, ln, b, mn, op in BODIES['slot1']:
    e('   0x%x %-20s %-6s %s' % (a, b, mn, op))
e('')
e('===== C2b full body dump of slot0 0x5d8900 =====')
for a, ln, b, mn, op in BODIES['slot0']:
    e('   0x%x %-20s %-6s %s' % (a, b, mn, op))
e('')

e('===== C3 +0x28 write scan correctness =====')
e('rows with a register-relative [reg+0x28] operand = %d' % len(mov28))
e('  of which memory-destination stores = %d' % sum(1 for x in mov28 if x[3]))
e('  of which NOT stores (register destination / read) = %d' % sum(1 for x in mov28 if not x[3]))
for x in [y for y in mov28 if not y[3]][:6]:
    e('    non-store 0x%x %-6s %s' % x[:3])
e('')

e('===== C4 dataflow probe: mov reg, 0xabfda0 then [reg+0x28] store =====')
e('rows moving immediate 0xabfda0 into a register = %d' % len(movbase))
hits = 0
addrs = sorted(rows)
for a, reg in movbase:
    for b2 in [x for x in addrs if a < x <= a + 40]:
        ln, by, mn, op = rows[b2]
        if re.search(r'\[\s*%s\s*\+\s*0x28\s*\]' % reg, op, re.I):
            e('    HIT 0x%x -> 0x%x %-6s %s' % (a, b2, mn, op))
            hits += 1
        if mn in ('ret', 'jmp') or mn.startswith('j') and toks(op) and toks(op)[0] < a:
            break
e('windows scanned per base-load = 40 insns ; [reg+0x28] hits = %d' % hits)
for a, reg in movbase:
    nxt = [x for x in addrs if a < x <= a + 12]
    e('   base load 0x%x reg=%s ; next 8 rows:' % (a, reg))
    for b2 in nxt[:8]:
        ln, by, mn, op = rows[b2]
        e('      0x%x %-18s %-6s %s' % (b2, by, mn, op))
e('')

e('===== C5 .rdata double decode (x87 operand constants) =====')
for va in (0x7eed08, 0x7eed10, 0x7e1718):
    i, u, hx = dq(va)
    e('   0x%x bytes=%s uint64=0x%x as_double=%r' % (va, hx, u, dbl(va)))
e('   0xabfdc8 is written with a double; 0x7eed08 is its divisor. 1.0 confirms a pass-through copy.')
e('')

e('===== C6 RTTI names =====')
for col_va in (0x806f28, 0x806f58):
    sig = int.from_bytes(pb(col_va, 4), 'little')
    off = int.from_bytes(pb(col_va + 4, 4), 'little')
    cdo = int.from_bytes(pb(col_va + 8, 4), 'little')
    ptd = int.from_bytes(pb(col_va + 12), 'little') if False else int.from_bytes(pb(col_va + 12, 4), 'little')
    pcd = int.from_bytes(pb(col_va + 16, 4), 'little')
    e('   COL 0x%x sig=0x%x offset=%d cdOffset=%d pTD=0x%x pCD=0x%x' % (col_va, sig, off, cdo, ptd, pcd))
    raw = pb(ptd + 8, 96)
    name = raw.split(b'\x00')[0].decode('ascii', 'replace')
    e('        type name = %s' % name)
    raw2 = pb(pcd + 8, 96)
    name2 = raw2.split(b'\x00')[0].decode('ascii', 'replace')
    e('        CD name   = %s' % name2)
e('')
e('   vtable 0x7eed20 class identity: object 0xabfda0 has vptr stored as immediate 0x7eed20')
e('   vtable 0x7eed40 written into 0xabfda0 by the destructor at 0x5d5b28')
e('   vtable 0x7eed60 written into a different object at 0x5d5be1 (esi from operator new)')
e('')

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(L) + '\n')
print('\n'.join(L))
print('WROTE', OUT)
