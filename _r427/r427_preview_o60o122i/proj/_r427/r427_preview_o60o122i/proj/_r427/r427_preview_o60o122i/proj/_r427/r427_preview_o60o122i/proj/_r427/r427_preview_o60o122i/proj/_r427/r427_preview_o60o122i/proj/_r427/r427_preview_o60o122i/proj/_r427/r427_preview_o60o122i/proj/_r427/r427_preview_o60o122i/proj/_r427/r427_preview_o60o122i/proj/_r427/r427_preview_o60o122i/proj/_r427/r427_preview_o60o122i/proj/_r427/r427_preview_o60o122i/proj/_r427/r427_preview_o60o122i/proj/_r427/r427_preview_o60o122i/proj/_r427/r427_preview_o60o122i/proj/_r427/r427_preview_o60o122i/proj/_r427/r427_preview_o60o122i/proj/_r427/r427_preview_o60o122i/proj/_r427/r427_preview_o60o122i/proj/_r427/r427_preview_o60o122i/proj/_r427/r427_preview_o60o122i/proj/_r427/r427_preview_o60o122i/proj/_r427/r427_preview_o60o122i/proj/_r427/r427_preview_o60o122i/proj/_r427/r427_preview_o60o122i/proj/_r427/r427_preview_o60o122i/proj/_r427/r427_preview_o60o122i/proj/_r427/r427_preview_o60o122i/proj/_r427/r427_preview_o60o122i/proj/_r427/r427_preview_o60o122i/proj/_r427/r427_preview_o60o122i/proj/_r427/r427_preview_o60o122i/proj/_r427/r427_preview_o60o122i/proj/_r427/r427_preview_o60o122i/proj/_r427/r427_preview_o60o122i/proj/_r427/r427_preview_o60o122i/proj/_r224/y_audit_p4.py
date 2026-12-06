#!/usr/bin/env python3
# R224-AUDIT phase4: resolve B anomalies + C details, read-only.
import re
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
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
X86 = X

def va2off(va):
    for v, o, rs, vs in S.values():
        if v <= va < v + rs:
            return o + (va - v)
    return None

def rd32(va):
    o = va2off(va)
    return None if o is None else int.from_bytes(raw[o:o + 4], 'little')

def sweep(a0, a1):
    va = a0
    while va < a1:
        o = va2off(va); n = min(0x10000, a1 - va); last = None
        for a, sz, mn, op in md.disasm_lite(raw[o:o + n], va):
            last = a + sz
            yield (a, sz, mn, op)
        va = (last if (last is not None and last >= va + n - 16) else (va if last is None else last) + 1)

CALLS = []
INS = {}
for a, sz, mn, op in sweep(TVA, TEND):
    INS[a] = (sz, mn, op)
    if mn in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', op):
        CALLS.append((a, mn, int(op, 16)))
print('[sweep] ins=%d rel=%d' % (len(INS), len(CALLS)))

TARGETS = [0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
           0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8]

print('\n=== B0 anomaly hunt ===')
print('rel targets in [0x7c2000,0x7c8500): %s' %
      sorted({hex(t) for a, m, t in CALLS if 0x7c2000 <= t < 0x7c8500}))
print('rel targets in [0x7b1000,0x7c8500): count=%d' %
      len({t for a, m, t in CALLS if 0x7b1000 <= t < 0x7c8500}))
print('who targets 0x7c6fc8 by rel: %s' % [(hex(a), m) for a, m, t in CALLS if t == 0x7c6fc8])
print('who targets 0x7bf220 by rel: %s' % [(hex(a), m) for a, m, t in CALLS if t == 0x7bf220])
for t in TARGETS:
    r = [(hex(a), m) for a, m, t2 in CALLS if t2 == t]
    if r:
        print('   target 0x%x rel refs %s' % (t, r))

TABLES = [0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0]
tables, ranges = {}, []
for base in TABLES:
    ents = []
    for i in range(1024):
        v = rd32(base + 4 * i)
        if v is None or not (TVA <= v < TEND):
            break
        ents.append(v)
    tables[base] = ents
    ranges.append((base, base + 4 * len(ents)))
print('\nfull tables:')
for b in TABLES:
    print('  0x%x n=%d: %s' % (b, len(tables[b]), [hex(x) for x in tables[b]]))
print('0x7c6fc8 in any table? %s' %
      [(hex(b), tables[b].index(0x7c6fc8)) for b in TABLES if 0x7c6fc8 in tables[b]])
print('any of the 15 in any table? %s' %
      [(hex(t), hex(b)) for t in TARGETS for b in TABLES if t in tables[b]])

print('\n=== B: proper closure ===')
R0, R1 = 0x7b1000, 0x7c8500
IM = {}
for a, sz, mn, op in sweep(R0, R1):
    IM[a] = (sz, mn, op)
print('window ins=%d' % len(IM))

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

COND = set('ja jae jb jbe je jne jz jnz jg jge jl jle jo jno js jns jp jnp jc jnc jecxz jcxz jpe jpo'.split())
print('jcc mnemonic coverage check: %s' %
      sorted({mn for a, sz, mn, op in IM.values() and [] })[:0])
allmn = {mn for sz, mn, op in IM.values() if mn.startswith('j')}
print('j-family mnemonics present in window: %s' % sorted(allmn))
COND |= allmn - {'jmp'}

def succ(addr, m):
    if addr not in IM: return []
    sz, mn, op = IM[addr]
    nxt = addr + sz
    if nxt >= R1: nxt = None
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
    if mn in COND:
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
    seen, par = set(), {}
    st = [r for r in roots if R0 <= r < R1]
    while st:
        a = st.pop()
        if a in seen: continue
        seen.add(a)
        for s in succ(a, m):
            if s is not None and R0 <= s < R1 and s not in seen:
                par[s] = a; st.append(s)
    return seen, par

BASE = dict(call_in=True, tables=True, ret_fall=False, no_tbl=True)
rel_roots = {t for a, m, t in CALLS if R0 <= t < R1}
tbl_roots = {e for b in tables for e in tables[b]}
print('rel roots=%d table roots=%d' % (len(rel_roots), len(tbl_roots)))
print('rel roots sample: %s' % sorted(hex(x) for x in rel_roots)[:10])
for nm, m in (('M0', dict(BASE)), ('M2 ret_fall', dict(BASE, ret_fall=True)),
              ('M3 tables_off', dict(BASE, tables=False)),
              ('M5 tbl_bytes_ok', dict(BASE, no_tbl=False))):
    s, par = closure(rel_roots | tbl_roots, m)
    hit = [t for t in TARGETS if t in s]
    print('[%s] reach=%d hit=%s' % (nm, len(s), [hex(x) for x in hit]))
    for t in hit:
        p, c = [], t
        while c in par: p.append(c); c = par[c]
        p.append(c)
        print('    path 0x%x: %s' % (t, ' <- '.join(hex(x) for x in reversed(p))))
    if nm == 'M0':
        M0 = (s, par)

# .rdata/.data dword roots
dr = []
for name in ('.rdata', '.data', '.text'):
    v, o, rs, vs = S[name]
    for i in range(rs // 4):
        d = int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')
        if R0 <= d < R1:
            dr.append((name, v + 4 * i, d))
print('\ndata dword roots into window: %d (%s)' %
      (len(dr), {n: sum(1 for x in dr if x[0] == n) for n in ('.rdata', '.data', '.text')}))
print('any data dword == one of the 15: %s' % [(n, hex(a), hex(d)) for n, a, d in dr if d in TARGETS])
s7, par7 = closure(rel_roots | tbl_roots | {d for n, a, d in dr}, dict(BASE))
print('[M7 data roots] reach=%d hit=%s' % (len(s7), [hex(t) for t in TARGETS if t in s7]))

# mid-instruction test: is each target a real instruction boundary reachable only via pointer?
print('\n=== mid-instruction test for the 15 targets ===')
for t in TARGETS:
    owner = None
    for a in range(t - 15, t):
        if a in IM:
            sz = IM[a][0]
            if a + sz > t:
                owner = (a, sz, IM[a][1], IM[a][2])
                break
    reach = (t in M0[0])
    print('  0x%06x boundary_ins=%s reachable=%s overlapped_by=%s' %
          (t, IM.get(t), reach, owner))

# ---------------------------------------------------------------- C details
print('\n=== C. 0x7c7371 ===')
F0, F1 = 0x7c7371, 0x7c8100
F = {}
for a in sorted(x for x in IM if F0 <= x < F1):
    F[a] = IM[a]
for a, sz, mn, op in sweep(F0, min(F1, TEND)):
    F[a] = (sz, mn, op)
print('func ins=%d' % len(F))

print('\n[C1] call sites:')
for a, m, t in CALLS:
    if t == 0x7c7371:
        pushes = 0
        for b in range(a - 40, a):
            if b in INS and INS[b][1] == 'push' and INS[b][0] == 1:
                pushes += 1
        print('  0x%x  push-count in preceding 40 bytes=%d' % (a, pushes))
        for b in sorted(x for x in INS if a - 24 <= x <= a + 8):
            print('     0x%x %s %s' % (b, INS[b][1], INS[b][2]))

print('\n[C1] callee arg frame map (from entry reads):')
for a in sorted(F):
    if 0x7c7371 <= a <= 0x7c73d6 and re.search(r'ebp \+ 0x', F[a][2]):
        print('   0x%x %-6s %s' % (a, F[a][1], F[a][2]))

print('\n[C2] loop body 0x7c758a..0x7c75d4:')
for a in sorted(x for x in F if 0x7c758a <= x < 0x7c75d4):
    print('   0x%x %-20s %-6s %s' % (a, raw[va2off(a):va2off(a) + F[a][0]].hex(), F[a][1], F[a][2]))

print('\n[C2] second-pass handoff 0x7c7b40..0x7c7b80:')
for a in sorted(x for x in F if 0x7c7b40 <= x < 0x7c7b80):
    print('   0x%x %-20s %-6s %s' % (a, raw[va2off(a):va2off(a) + F[a][0]].hex(), F[a][1], F[a][2]))

print('\n[C2] esi/edi direction evidence: first byte-load/store in main loop 0x7c75a1..0x7c7600:')
for a in sorted(x for x in F if 0x7c75a1 <= x < 0x7c7600):
    print('   0x%x %-20s %-6s %s' % (a, raw[va2off(a):va2off(a) + F[a][0]].hex(), F[a][1], F[a][2]))

print('\n[C3] every [ebp +/- imm] access, annotated with region:')
for a in sorted(F):
    op = F[a][2]; mn = F[a][1]
    if re.search(r'\[ebp( \+ 0x[0-9a-f]+)?\]', op):
        zone = 'ENTRY-FRAME' if a < 0x7c73d3 else 'AFTER-ebp-reload'
        print('   0x%x %-6s %-34s %s' % (a, mn, op, zone))

print('\n[C3] all cmp/test/jcc in dispatcher 0x7c7371..0x7c73c3:')
for a in sorted(x for x in F if 0x7c7371 <= x < 0x7c73c3):
    if F[a][1].startswith('j') or F[a][1] in ('cmp', 'test'):
        print('   0x%x %-6s %s' % (a, F[a][1], F[a][2]))

print('\n[C3] eax writes anywhere in 0x7c7371..0x7c75cc:')
for a in sorted(x for x in F if 0x7c7371 <= x < 0x7c75cc):
    if re.search(r'\beax\b', F[a][2]) and not F[a][1].startswith('j'):
        print('   0x%x %-6s %s' % (a, F[a][1], F[a][2]))

print('\n[C4] state-block accesses (capstone operands), base==ebx:')
for a in sorted(F):
    ins = None
    for i in mdl.disasm(raw[va2off(a):va2off(a) + 16], a):
        ins = i; break
    if ins is None: continue
    for o in ins.operands:
        if o.type == X86.X86_OP_MEM and o.mem.base == X86.X86_REG_EBX and o.mem.index == 0:
            print('   0x%06x %-6s %-34s disp=0x%-3x %s' %
                  (a, ins.mnemonic, ins.op_str, o.mem.disp,
                   'PASS1' if a < 0x7c7b4e else 'PASS2'))
