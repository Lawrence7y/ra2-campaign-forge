#!/usr/bin/env python3
# R224-AUDIT phase9: final gap-closing, read-only.
import re, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import capstone.x86 as X
import pefile

raw = open('ra2bench/gamemd.exe', 'rb').read()
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
S = {s.Name.rstrip(b'\0').decode(): (IB + s.VirtualAddress, s.PointerToRawData,
                                     s.SizeOfRawData, s.Misc_VirtualSize) for s in pe.sections}
TVA, TOFF, TSZ, TVSZ = S['.text']
TEND = TVA + min(TSZ, TVSZ)
md = Cs(CS_ARCH_X86, CS_MODE_32)
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True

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

def decd(va):
    o = va2off(va)
    if o is None: return None
    for i in mdd.disasm(raw[o:o + 16], va):
        return i
    return None

TARGETS = [0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
           0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8]
TS = set(TARGETS)
TABLES = [0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0]
tables = {}
for b in TABLES:
    e = []
    for i in range(1024):
        o = va2off(b + 4 * i)
        v = int.from_bytes(raw[o:o + 4], 'little')
        if not (TVA <= v < TEND): break
        e.append(v)
    tables[b] = e
ranges = [(b, b + 4 * len(tables[b])) for b in TABLES]
def in_tbl(a): return any(x <= a < y for x, y in ranges)
def disp_of(op):
    m = re.search(r'\[\s*([^\]]+)\]', op)
    if not m: return None
    last = None
    for mm in re.finditer(r'([+\-]?)\s*(?:0x([0-9a-fA-F]+)|(\d+))', m.group(1)):
        v = int(mm.group(2), 16) if mm.group(2) else int(mm.group(3))
        last = -v if mm.group(1) == '-' else v
    return last
JFAM = set('ja jae jb jbe je jne jg jge jl jle jo jno js jns jp jnp jc jnc jecxz jcxz jpe jpo'.split())

def closure(roots, lo, hi, ret_fall=False):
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
        if nxt is not None and in_tbl(nxt): nxt = None
        sc = []
        if mn == 'call':
            if re.fullmatch(r'0x[0-9a-f]+', op):
                t = int(op, 16)
                if not in_tbl(t): sc.append(t)
                else: sat.append(('call_into_tbl', a))
            if nxt: sc.append(nxt)
        elif mn == 'jmp':
            if re.fullmatch(r'0x[0-9a-f]+', op):
                t = int(op, 16)
                if not in_tbl(t): sc.append(t)
                else: sat.append(('jmp_into_tbl', a))
            else:
                d = disp_of(op)
                if 'ptr [' in op and d in tables: sc += tables[d]
        elif mn in JFAM:
            if re.fullmatch(r'0x[0-9a-f]+', op):
                t = int(op, 16)
                if not in_tbl(t): sc.append(t)
            if nxt: sc.append(nxt)
        elif mn.startswith('ret') or mn in ('int3', 'hlt'):
            if ret_fall and nxt: sc.append(nxt)
        else:
            if nxt: sc.append(nxt)
        for s in sc:
            if lo <= s < hi and s not in seen:
                par.setdefault(s, a); st.append(s)
    return seen, par

roots = set()
for i in range(TOFF, TOFF + min(TSZ, TVSZ) - 5):
    if raw[i] in (0xE8, 0xE9):
        src = TVA + (i - TOFF)
        t = src + 5 + struct.unpack('<i', raw[i + 1:i + 5])[0]
        if TVA <= t < TEND: roots.add(t)
roots |= {v for b in TABLES for v in tables[b]}
REACH, PAR = closure(roots, 0x7c2000, 0x7c8500)

print('=== 1. are the slot writers / call sites / dispatcher reachable in M0? ===')
for a in (0x7be6be, 0x7be6c9, 0x7be6cf, 0x7be741, 0x7be7f8, 0x7bea07, 0x7bea0f,
          0x7c3230, 0x7c3234, 0x7c323c, 0x7c324e, 0x7c325a, 0x7c24a2, 0x7c2557, 0x6660ed, 0x671762, 0x7112b4):
    print('   0x%06x in_reachable_window_set=%s' % (a, a in REACH))
print('   reachable set size in window 0x7c2000..0x7c8500 = %d' % len(REACH))
print('   slot-call sites are the only path in: 0x7bea07/0x7bea0f reachable=%s/%s'
      % (0x7bea07 in REACH, 0x7bea0f in REACH))

print('\n=== 2. wider stores overlapping dword slots 0x784 / 0x788 (whole .text) ===')
hits = []
va = TVA
while va < TEND:
    i = decd(va)
    if i is None:
        va += 1; continue
    for o in i.operands:
        if o.type == X.X86_OP_MEM and o.mem.index == 0 and o.mem.base != 0:
            d = o.mem.disp
            szb = 4
            if i.mnemonic.startswith('fst'):
                szb = 8 if 'qword' in i.op_str else 4
            for slot in (0x784, 0x788):
                if d < slot + 4 and d + szb > slot and d != slot:
                    hits.append((va, i.mnemonic, i.op_str, d, szb, slot))
    va += i.size
for h in hits:
    print('   overlap 0x%06x %-6s %-38s disp=0x%x size=%d covers slot 0x%x' % h)
print('   total overlapping-but-not-equal stores = %d' % len(hits))

print('\n=== 3. [ebp+0x10] / [ebp+0x14] / [ebp+0x18] / [ebp+0x1c] frame reads in dispatcher ===')
for a in range(0x7c7371, 0x7c73d6):
    i = dec(a)
    if i is None: continue
    sz, mn, op = i
    if re.search(r'\[ebp \+ 0x(10|14|18|1c)\]', op):
        print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))
print('   (all dispatcher comparisons)')
for a in range(0x7c7371, 0x7c73d6):
    i = dec(a)
    if i is None: continue
    sz, mn, op = i
    if mn in ('cmp', 'test') or mn.startswith('j'):
        print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))

print('\n=== 4. count arithmetic per loop (stride x iterations vs [ebp+0x18]) ===')
def show(a0, a1, tag):
    print('  -- %s' % tag)
    a = a0
    while a < a1:
        i = dec(a)
        if i is None: a += 1; continue
        sz, mn, op = i
        if re.search(r'\[ebp \+ 0x18\]|shr +(ebp|edx), *(1|3|4)|add +(esi|edi),|dec +(ebp|edx)|jle|sub +(esi|edi),|cmp +(ebp|edx),', op) or mn in ('shr', 'jle'):
            print('     0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))
        a += sz
show(0x7c73d0, 0x7c73f0, 'entry1 (cx=0x10, dx=1) setup')
show(0x7c7590, 0x7c75b0, 'loop1 tail')
show(0x7c7792, 0x7c77b8, 'entry2 (cx=0x10, dx=2) setup')
show(0x7c7958, 0x7c7970, 'loop2 tail')
show(0x7c7b4a, 0x7c7b90, 'pass2 setup')
show(0x7c7d28, 0x7c7d42, 'pass2 loop tail')

print('\n=== 5. does the cx==8 path touch eax / return anything? ===')
for a in (0x7c7371, 0x7c7379, 0x7c737c, 0x7c7380, 0x7c7384, 0x7c738a, 0x7c7390, 0x7c75cc):
    i = dec(a)
    print('   0x%06x %s' % (a, i))
print('   callers ignore eax:')
for a in (0x7c24a7, 0x7c255f, 0x7c2565):
    print('   0x%06x %s %s' % (a, dec(a)[1], dec(a)[2]))

print('\n=== 6. window instruction count three ways ===')
lin = {}
va = 0x7c2000
while va < 0x7c8500:
    o = va2off(va); n = min(0x10000, 0x7c8500 - va); last = None
    for a, sz, mn, op in md.disasm_lite(raw[o:o + n], va):
        lin[a] = sz; last = a + sz
    va = last if (last is not None and last >= va + n - 16) else ((va if last is None else last) + 1)
print('   linear sweep of [0x7c2000,0x7c8500): %d instructions' % len(lin))
print('   on-demand closure reachable: %d' % len(REACH))
print('   linear-sweep bytes covered = 0x%x of 0x%x' % (sum(lin.values()), 0x7c8500 - 0x7c2000))
print('   targets decoded as instruction boundaries in linear map: %s'
      % [(hex(t), t in lin) for t in TARGETS])
