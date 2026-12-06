#!/usr/bin/env python3
# R224-AUDIT phase8: final decisive numbers. read-only.
import re, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

raw = open('ra2bench/gamemd.exe', 'rb').read()
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
S = {s.Name.rstrip(b'\0').decode(): (IB + s.VirtualAddress, s.PointerToRawData,
                                     s.SizeOfRawData, s.Misc_VirtualSize) for s in pe.sections}
TVA, TOFF, TSZ, TVSZ = S['.text']
TEND = TVA + min(TSZ, TVSZ)
md = Cs(CS_ARCH_X86, CS_MODE_32)

def va2off(va):
    for v, o, rs, vs in S.values():
        if v <= va < v + rs:
            return o + (va - v)
    return None

CACHE = {}
def dec(va):
    if va in CACHE: return CACHE[va]
    o = va2off(va); r = None
    if o is not None:
        for a, sz, mn, op in md.disasm_lite(raw[o:o + 16], va):
            if a == va: r = (sz, mn, op)
            break
    CACHE[va] = r
    return r

def linear(va0, va1):
    """resumable linear sweep over [va0,va1) -> dict addr->(size,mnem,op)"""
    out = {}
    va = va0
    while va < va1:
        o = va2off(va); n = min(0x10000, va1 - va); last = None
        for a, sz, mn, op in md.disasm_lite(raw[o:o + n], va):
            out[a] = (sz, mn, op); last = a + sz
        if last is None: va += 1
        elif last >= va + n - 16: va = last
        else: va = last + 1
    return out

TARGETS = [0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
           0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8]
TS = set(TARGETS)

TABLES = [0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0]
tables, ranges = {}, []
for b in TABLES:
    e = []
    for i in range(1024):
        o = va2off(b + 4 * i)
        v = int.from_bytes(raw[o:o + 4], 'little')
        if not (TVA <= v < TEND): break
        e.append(v)
    tables[b] = e; ranges.append((b, b + 4 * len(e)))

def in_tbl(a): return any(b0 <= a < b1 for b0, b1 in ranges)

def disp_of(op):
    m = re.search(r'\[\s*([^\]]+)\]', op)
    if not m: return None
    last = None
    for mm in re.finditer(r'([+\-]?)\s*(?:0x([0-9a-fA-F]+)|(\d+))', m.group(1)):
        v = int(mm.group(2), 16) if mm.group(2) else int(mm.group(3))
        last = -v if mm.group(1) == '-' else v
    return last

JFAM = set('ja jae jb jbe je jne jg jge jl jle jo jno js jns jp jnp jc jnc jecxz jcxz jpe jpo'.split())

def closure(roots, lo, hi, ret_fall=False, no_tbl=True, call_in=True, use_tables=True, verbose=False):
    seen, par, sat = set(), {}, []
    st = [r for r in roots if lo <= r < hi]
    while st:
        a = st.pop()
        if a in seen: continue
        ins = dec(a)
        if ins is None: continue
        seen.add(a)
        sz, mn, op = ins
        nxt = a + sz
        if nxt >= hi: nxt = None
        if no_tbl and nxt is not None and in_tbl(nxt): nxt = None
        sc = []
        if mn == 'call':
            if re.fullmatch(r'0x[0-9a-f]+', op):
                t = int(op, 16)
                if call_in and not (no_tbl and in_tbl(t)): sc.append(t)
            if nxt: sc.append(nxt)
        elif mn == 'jmp':
            if re.fullmatch(r'0x[0-9a-f]+', op):
                t = int(op, 16)
                if not (no_tbl and in_tbl(t)): sc.append(t)
            else:
                d = disp_of(op)
                if 'ptr [' in op and d in tables and use_tables: sc += tables[d]
        elif mn in JFAM:
            if re.fullmatch(r'0x[0-9a-f]+', op):
                t = int(op, 16)
                if not (no_tbl and in_tbl(t)): sc.append(t)
            if nxt: sc.append(nxt)
        elif mn.startswith('ret') or mn in ('int3', 'hlt'):
            if ret_fall and nxt: sc.append(nxt)
        else:
            if nxt: sc.append(nxt)
        for s in sc:
            if lo <= s < hi and s not in seen:
                par.setdefault(s, a); st.append(s)
    return seen, par

# roots: byte-scan e8/e9 (superset) + table entries
allroots = set()
for i in range(TOFF, TOFF + min(TSZ, TVSZ) - 5):
    if raw[i] in (0xE8, 0xE9):
        src = TVA + (i - TOFF)
        t = src + 5 + struct.unpack('<i', raw[i + 1:i + 5])[0]
        if TVA <= t < TEND: allroots.add(t)
allroots |= {v for b in TABLES for v in tables[b]}
print('[roots] byte-scan e8/e9 targets in .text = %d (+ %d table entries)'
      % (len(allroots - {v for b in TABLES for v in tables[b]}), len({v for b in TABLES for v in tables[b]})))

for lo, hi, tag in ((0x7c2000, 0x7c8500, 'main-session window'), (0x7b1000, 0x7c8500, 'wide region')):
    lin = linear(lo, hi)
    s, p = closure(allroots, lo, hi)
    s2, _ = closure(allroots, lo, hi, ret_fall=True)
    hit = sorted(t for t in TARGETS if t in s)
    hit2 = sorted(t for t in TARGETS if t in s2)
    # data-root variant (.rdata/.data only)
    dr = []
    for nm in ('.rdata', '.data'):
        v, o, rs, vs = S[nm]
        for i in range(rs // 4):
            d = int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')
            if lo <= d < hi: dr.append(d)
    s3, _ = closure(allroots | set(dr), lo, hi)
    hit3 = sorted(t for t in TARGETS if t in s3)
    print('\n[%s 0x%x..0x%x] linear_sweep_ins=%d  bytes=%d'
          % (tag, lo, hi, len(lin), hi - lo))
    print('   M0 (call_in, tables, ret_stop, no_tbl_entry): reach=%d hit=%d %s'
          % (len(s), len(hit), [hex(x) for x in hit]))
    print('   M2 (ret_fallthrough):                          reach=%d hit=%d %s'
          % (len(s2), len(hit2), [hex(x) for x in hit2]))
    print('   M7 (.rdata+.data dword roots, ret_stop):       roots_extra=%d reach=%d hit=%d %s'
          % (len(dr), len(s3), len(hit3), [hex(x) for x in hit3]))

print('\n[dump] .rdata/.data dwords equal to a target: %s'
      % [(nm, hex(v), hex(d)) for nm in ('.rdata', '.data')
         for v, o, rs, vs in [S[nm]] for i in range(rs // 4)
         for d in [int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')] if d in TS])
print('[dump] .rdata/.data byte-unaligned occurrences: %s'
      % [(nm, hex(v + (j - o))) for nm in ('.rdata', '.data')
         for v, o, rs, vs in [S[nm]] for t in TARGETS for j in
         [raw.find(t.to_bytes(4, 'little'), o, o + rs)] if j > 0])

print('\n=== C2: count semantics: iterations x stride ===')
f = {}
va = 0x7c7371
while va < 0x7c8100:
    i = dec(va)
    if i is None: va += 1; continue
    f[va] = i; va += i[0]
for a in (0x7c73d3, 0x7c73d6, 0x7c73e0, 0x7c73e2, 0x7c73e3, 0x7c73e8, 0x7c7596, 0x7c759a,
          0x7c759d, 0x7c75a0, 0x7c75a1, 0x7c7798, 0x7c779b, 0x7c779d, 0x7c77aa, 0x7c7962,
          0x7c7965, 0x7c7968, 0x7c7b57, 0x7c7b5a, 0x7c7b5d, 0x7c7b68, 0x7c7b6b, 0x7c7d32,
          0x7c7d35, 0x7c7d38):
    if a in f:
        sz, mn, op = f[a]
        print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))

print('\n=== A5: source value of each non-imm slot write ===')
for a, tag in ((0x6660ed, '0x784<-eax'), (0x7be6c9, '0x784<-eax'), (0x7c3234, '0x784<-edx'),
               (0x671762, '0x788<-eax'), (0x7112b4, '0x788<-ebx'), (0x7be6cf, '0x788<-eax'),
               (0x7c324e, '0x788<-eax')):
    back = []
    va = a - 1
    inv = []
    for k in range(1, 40):
        i = dec(a - k)
        if i and (a - k) + i[0] == a:
            inv.append((a - k, i));
    for p, i in inv[:8]:
        back.append('0x%x:%s %s' % (p, i[1], i[2]))
    print('   0x%06x %s ; preceding decoded instrs: %s' % (a, tag, back))

print('\n=== A extra: x87 / 8-byte stores overlapping 0x784 ===')
for a in sorted(f):
    pass
for va in range(0x66f270, 0x66f2b0):
    i = dec(va)
    if i and re.search(r'0x78[0-9a-f]\]', i[2]) and i[1] != 'mov':
        print('   0x%06x %-18s %-6s %s' % (va, raw[va2off(va):va2off(va) + i[0]].hex(), i[1], i[2]))
print('   (qword stores at 0x66f282 [esi+0x778] and 0x66f2a9 [esi+0x780] cover 0x778..0x787)')
