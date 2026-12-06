#!/usr/bin/env python3
# R224-AUDIT phase6: authoritative reachability (on-demand decode, no linear-sweep data
# contamination) + byte-scan root superset + C4 second-pass dump checks.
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
W0, W1 = 0x7b1000, 0x7c8500          # region containing all 15 targets
md = Cs(CS_ARCH_X86, CS_MODE_32)

def va2off(va):
    for v, o, rs, vs in S.values():
        if v <= va < v + rs:
            return o + (va - v)
    return None

def rd32(va):
    o = va2off(va)
    return None if o is None else int.from_bytes(raw[o:o + 4], 'little')

CACHE = {}
def dec(va):
    if va in CACHE: return CACHE[va]
    o = va2off(va)
    r = None
    if o is not None:
        for a, sz, mn, op in md.disasm_lite(raw[o:o + 16], va):
            if a == va:
                r = (sz, mn, op)
            break
    CACHE[va] = r
    return r

TARGETS = [0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
           0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8]
TS = set(TARGETS)
print('[targets] %d unique, sorted %s' % (len(TS), [hex(x) for x in sorted(TS)]))
print('[targets] each decodes to a real instruction here:')
for t in TARGETS:
    print('   0x%06x %s' % (t, dec(t)))

# ---------------- byte-level root superset: every e8/e9 rel32 in .text ----------
roots_byte = {}
n_e8 = 0
for i in range(TOFF, TOFF + min(TSZ, TVSZ) - 5):
    if raw[i] in (0xE8, 0xE9):
        n_e8 += 1
        src = TVA + (i - TOFF)
        rel = struct.unpack('<i', raw[i + 1:i + 5])[0]
        tgt = src + 5 + rel
        if W0 <= tgt < W1:
            roots_byte.setdefault(tgt, []).append((src, 'e8' if raw[i] == 0xE8 else 'e9'))
print('\n[roots] byte-scan e8/e9 total=%d ; distinct targets in [0x%x,0x%x)=%d'
      % (n_e8, W0, W1, len(roots_byte)))
hits = [(hex(t), [hex(s) for s, k in v]) for t, v in roots_byte.items() if t in TS]
print('[roots] any byte-scan e8/e9 target equals one of the 15? %s' % hits)
print('[roots] targets inside 0x7c2000..0x7c8500: %d' %
      len([t for t in roots_byte if 0x7c2000 <= t < 0x7c8500]))

TABLES = [0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0]
tables, ranges = {}, []
for b in TABLES:
    e = []
    for i in range(1024):
        v = rd32(b + 4 * i)
        if v is None or not (TVA <= v < TEND):
            break
        e.append(v)
    tables[b] = e
    ranges.append((b, b + 4 * len(e)))
tbl_roots = {v for b in TABLES for v in tables[b]}
print('[roots] table entries=%d ; any table entry == one of the 15? %s'
      % (len(tbl_roots), [hex(x) for x in tbl_roots & TS]))

def in_tbl(a):
    return any(b0 <= a < b1 for b0, b1 in ranges)

def disp_of(op):
    m = re.search(r'\[\s*([^\]]+)\]', op)
    if not m: return None
    last = None
    for mm in re.finditer(r'([+\-]?)\s*(?:0x([0-9a-fA-F]+)|(\d+))', m.group(1)):
        v = int(mm.group(2), 16) if mm.group(2) else int(mm.group(3))
        last = -v if mm.group(1) == '-' else v
    return last

JFAM = set('ja jae jb jbe je jne jg jge jl jle jo jno js jns jp jnp jc jnc jecxz jcxz jpe jpo'.split())

def succ(addr, m):
    ins = dec(addr)
    if ins is None: return []
    sz, mn, op = ins
    nxt = addr + sz
    if nxt >= W1: nxt = None
    if m['no_tbl'] and nxt is not None and in_tbl(nxt): nxt = None
    if mn == 'call':
        r = []
        if re.fullmatch(r'0x[0-9a-f]+', op):
            t = int(op, 16)
            if m['call_in'] and not (m['no_tbl'] and in_tbl(t)): r.append(t)
        if nxt: r.append(nxt)
        return r
    if mn == 'jmp':
        if re.fullmatch(r'0x[0-9a-f]+', op):
            t = int(op, 16)
            return [] if (m['no_tbl'] and in_tbl(t)) else [t]
        d = disp_of(op)
        if 'ptr [' in op and d in tables and m['tables']:
            return list(tables[d])
        return []
    if mn in JFAM:
        r = []
        if re.fullmatch(r'0x[0-9a-f]+', op):
            t = int(op, 16)
            if not (m['no_tbl'] and in_tbl(t)): r.append(t)
        if nxt: r.append(nxt)
        return r
    if mn.startswith('ret') or mn in ('int3', 'hlt'):
        return [nxt] if (m['ret_fall'] and nxt) else []
    return [nxt] if nxt else []

def closure(roots, m):
    seen, par, bad = set(), {}, 0
    st = [r for r in roots if W0 <= r < W1]
    while st:
        a = st.pop()
        if a in seen: continue
        if dec(a) is None:
            bad += 1
            continue
        seen.add(a)
        for s in succ(a, m):
            if s is not None and W0 <= s < W1 and s not in seen:
                par.setdefault(s, a)
                st.append(s)
    return seen, par, bad

BASE = dict(call_in=True, tables=True, ret_fall=False, no_tbl=True)
for name, m, extra in (
        ('M0 rel_roots+tables', BASE, set()),
        ('M1 no_call_follow', dict(BASE, call_in=False), set()),
        ('M2 ret_fallthrough', dict(BASE, ret_fall=True), set()),
        ('M3 no_table_expansion', dict(BASE, tables=False), set()),
        ('M5 table_bytes_enterable', dict(BASE, no_tbl=False), set()),
):
    roots = set(roots_byte) | tbl_roots | extra
    s, par, bad = closure(roots, m)
    hit = sorted(t for t in TARGETS if t in s)
    print('\n[B %s] roots=%d reachable_ins=%d undecodable_roots=%d hit=%d %s'
          % (name, len(roots), len(s), bad, len(hit), [hex(x) for x in hit]))
    for t in hit[:3]:
        p, c = [], t
        while c in par: p.append(c); c = par[c]
        p.append(c)
        print('    path 0x%x: %s' % (t, ' <- '.join(hex(x) for x in reversed(p[-40:]))))

# data dword roots
dr = []
for nm in ('.rdata', '.data', '.text'):
    v, o, rs, vs = S[nm]
    for i in range(rs // 4):
        d = int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')
        if W0 <= d < W1:
            dr.append((nm, v + 4 * i, d))
s, par, bad = closure(set(roots_byte) | tbl_roots | {d for nm, a, d in dr}, BASE)
print('\n[B M7 +data_dword_roots(.rdata+.data+.text)] roots_extra=%d reach=%d hit=%s'
      % (len(dr), len(s), [hex(t) for t in TARGETS if t in s]))
print('[B M7] data dwords equal to a target: %s' %
      [(nm, hex(a), hex(d)) for nm, a, d in dr if d in TS])

# is any target reachable if we additionally seed from the two indirect-call sites' obj?
print('\n[B] seed test: closure starting at 0x7be640 (obj ctor) and 0x7bea07:')
for seed in (0x7be640, 0x7bea07, 0x7c3230, 0x6660d0):
    s2, par2, bad2 = closure({seed}, BASE)
    print('   seed 0x%x -> reach=%d hit=%s' % (seed, len(s2), [hex(t) for t in TARGETS if t in s2]))

# ---------------- C4 second pass dumps -------------------------------------
print('\n=== C4: dumps (objdump-verified spans) ===')
def dump(a0, a1):
    out = []
    va = a0
    while va < a1:
        ins = dec(va)
        if ins is None:
            out.append('0x%06x  ?? undecodable bytes %s' % (va, raw[va2off(va):va2off(va) + 8].hex()))
            va += 1
            continue
        sz, mn, op = ins
        out.append('0x%06x  %-18s %-6s %s' % (va, raw[va2off(va):va2off(va) + sz].hex(), mn, op))
        va += sz
    return out

for a0, a1, tag in ((0x7c7b40, 0x7c7b90, 'pass2 entry'),
                    (0x7c795a, 0x7c79a0, 'pass1(dx=2) loop tail'),
                    (0x7c7d40, 0x7c7d75, 'pass2 loop tail'),
                    (0x7c7b18, 0x7c7b40, 'table 0x7c7b1c/0x7c7b3c area')):
    print('--- %s 0x%x..0x%x' % (tag, a0, a1))
    for l in dump(a0, a1):
        print('   ' + l)

print('\n[C4] reachability of the pass-2 header 0x7c7b4e..0x7c7b68 from the two real entries:')
for seed in (0x7c73c3, 0x7c7788):
    s3, par3, _ = closure({seed}, dict(BASE, no_tbl=False))
    print('   entry 0x%x reach=%d ; contains 0x7c7b4e? %s ; 0x7c7b61? %s ; 0x7c7d5b? %s' %
          (seed, len(s3), 0x7c7b4e in s3, 0x7c7b61 in s3, 0x7c7d5b in s3))
print('\n[C3] reachability of decode body from cx==8 path:')
s4, _, _ = closure({0x7c7371}, dict(BASE, no_tbl=False))
print('   from function entry: reach=%d ; epilogue 0x7c75cc in set? %s ; body 0x7c7428? %s ; 0x7c75c3? %s'
      % (len(s4), 0x7c75cc in s4, 0x7c7428 in s4, 0x7c75c3 in s4))
