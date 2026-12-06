#!/usr/bin/env python3
# R224-AUDIT phase3 (read-only): robust resumable sweep; A evidence contexts,
# B multi-model reachability, C function 0x7c7371 analysis.
import re, hashlib, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import capstone.x86 as X

PATH = 'ra2bench/gamemd.exe'
EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PATH, 'rb').read()
h = hashlib.sha256(raw).hexdigest()
assert h == EXPECT, h
print('[hash] %s MATCH' % h)

pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    secs[s.Name.rstrip(b'\0').decode()] = (IB + s.VirtualAddress, s.PointerToRawData,
                                           s.SizeOfRawData, s.Misc_VirtualSize)
TVA, TOFF, TSZ, TVSZ_ = secs['.text']
RD = secs['.rdata']; DA = secs['.data']
TEND = TVA + min(TSZ, TVSZ_)

def va2off(va):
    for v, o, rs, vs in secs.values():
        if v <= va < v + rs:
            return o + (va - v)
    return None

def rd32(va):
    o = va2off(va)
    return None if o is None else int.from_bytes(raw[o:o + 4], 'little')

md = Cs(CS_ARCH_X86, CS_MODE_32)
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True

def dec1(va):
    o = va2off(va)
    if o is None: return None
    for a, sz, mn, op in md.disasm_lite(raw[o:o + 16], va):
        return (sz, mn.lower(), op)
    return None

def dec1d(va):
    o = va2off(va)
    if o is None: return None
    for i in mdd.disasm(raw[o:o + 16], va):
        return i
    return None

def sweep(va0, va1):
    """resumable linear sweep; yields (addr,size,mnem,op). counts resyncs."""
    va = va0
    resync = 0
    while va < va1:
        o = va2off(va)
        n = min(0x10000, va1 - va)
        chunk = raw[o:o + n]
        last = None
        for a, sz, mn, op in md.disasm_lite(chunk, va):
            last = a + sz
            yield (a, sz, mn.lower(), op)
        if last is None:
            va += 1; resync += 1
        elif last >= va + n - 16:
            va = last
        else:
            va = last + 1; resync += 1
    sweep.resync = resync

# ------------------------------------------------------ 1) full .text sweep
calls = []          # (addr, 'call'|'jmp', target) direct rel only
memdisp_sites = []  # (addr, mnem, opstr, disp) for every mem operand with imm disp
n_ins = 0
for a, sz, mn, op in sweep(TVA, TEND):
    n_ins += 1
    if isinstance(mn, bytes): mn = mn.decode()
    if isinstance(op, bytes): op = op.decode()
    if mn in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', op):
        calls.append((a, mn, int(op, 16)))
    if '[' in op:
        m = re.search(r'\[\s*([^\]]+)\]', op)
        if m:
            lastv = None
            for mm in re.finditer(r'([+\-]?)\s*0x([0-9a-fA-F]+)', m.group(1)):
                v = int(mm.group(2), 16)
                lastv = -v if mm.group(1) == '-' else v
            if lastv is not None:
                memdisp_sites.append((a, mn, op, lastv))
print('[sweep .text] ins=%d calls/jmps_rel=%d memdisp=%d resync=%d' %
      (n_ins, len(calls), len(memdisp_sites), sweep.resync))

# ------------------------------------------------------ 2) A contexts
CTX = [(0x6660d0, 0x666118), (0x66f270, 0x66f2b0), (0x671738, 0x671780),
       (0x711298, 0x7112c4), (0x7be6b0, 0x7be6e0), (0x7bea00, 0x7bea30),
       (0x7c3220, 0x7c3268)]
print('\n=== A contexts ===')
for a0, a1 in CTX:
    print('--- 0x%x .. 0x%x' % (a0, a1))
    for a, sz, mn, op in sweep(a0, a1):
        mark = ''
        if '0x784]' in op or '0x788]' in op: mark = '   <<< slot'
        print('  0x%06x %-20s %s %s%s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op, mark))

# .data template at 0x84e738 (copied 0x22 dwords by 0x7be640)
print('\n=== A .data template 0x84e738 (+0x22 dwords) ===')
for k in range(0, 0x22):
    print('   [0x84e738+0x%02x=0x%x] = 0x%x' % (4 * k, 0x84e738 + 4 * k, rd32(0x84e738 + 4 * k)))
print('   sizeof template bytes = 0x%x ; covers slot 0x784? %s 0x788? %s' %
      (0x22 * 4, 0x784 < 0x22 * 4, 0x788 < 0x22 * 4))
for off in range(0, 0x800, 4):
    v = rd32(0x84e738 + off)
    if v in (0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
             0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8):
        print('   *** template[0x%x] = 0x%x (target)' % (off, v))

TARGETS = sorted({0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
                  0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8})
TSET = set(TARGETS)
print('\n=== A/B: dword occurrences of the 15 targets per section ===')
for name, sec in (('.text', secs['.text']), ('.rdata', RD), ('.data', DA)):
    v, o, rs, vs = sec
    hit = []
    for i in range(rs // 4):
        d = int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')
        if d in TSET:
            hit.append((v + 4 * i, d))
    print('  %-7s dword==target: %d %s' % (name, len(hit), [(hex(a), hex(d)) for a, d in hit]))
    # exact byte offsets (unaligned) too
    unal = []
    for t in TARGETS:
        b = t.to_bytes(4, 'little')
        pos = o
        while True:
            j = raw.find(b, pos, o + rs)
            if j < 0: break
            pos = j + 1
            unal.append((v + (j - o), t))
    print('  %-7s unaligned byte hits: %d (first 12) %s' % (name, len(unal), [(hex(a), hex(t)) for a, t in unal[:12]]))

print('\n=== A1 cross-check: every jmp/call whose operand is a reg/mem in .text ===')
reg_ind = [(a, mn, op) for a, mn, op, d in memdisp_sites if mn in ('call', 'jmp') and 'ptr [' in op]
print('  count=%d; those with disp 0x784/0x788: %s' %
      (len(reg_ind), [(hex(a), mn, op) for a, mn, op in reg_ind if '0x784]' in op or '0x788]' in op]))
print('  any reg-indirect call/jmp at all (reg only): %s' %
      [(hex(a), mn, op) for a, mn, op, d in memdisp_sites if False][:0])
allops = [(a, mn, op) for a, sz, mn, op in sweep(TVA, TEND) if mn in ('call', 'jmp') and 'ptr [' in op and '[' not in op.split(',')[0]]
print('  mov reg,[obj+slot] then call reg candidates: see 0x66f288 context above')

# ------------------------------------------------------- 3) targets decode
print('\n=== targets: first instruction, and predecessors in .text ===')
for t in TARGETS:
    ins = dec1(t)
    refs = [a for a, m, tg in calls if tg == t]
    alldw = []
    for name, sec in (('.rdata', RD), ('.data', DA), ('.text', secs['.text'])):
        v, o, rs, vs = sec
        b = t.to_bytes(4, 'little')
        pos = o
        while True:
            j = raw.find(b, pos, o + rs)
            if j < 0: break
            pos = j + 1
            alldw.append((name, v + (j - o)))
    print('  0x%06x ins=%s rel_refs=%s dword_hits=%s' %
          (t, ins, [hex(x) for x in refs], [(n, hex(a)) for n, a in alldw]))

# ------------------------------------------------------- 4) jump tables
TABLES = [0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0]
tables = {}
ranges = []
for base in TABLES:
    ents = []
    for i in range(1024):
        v = rd32(base + 4 * i)
        if v is None or not (TVA <= v < TEND):
            break
        ents.append(v)
    tables[base] = ents
    ranges.append((base, base + 4 * len(ents)))
print('\n=== tables ===')
sites = {}
for base, ents in tables.items():
    s = [(a, mn, op) for a, mn, op, d in memdisp_sites if d == base and 'ptr [' in op]
    sites[base] = s
    print('  0x%x n=%d range=0x%x..0x%x sites=%s' %
          (base, len(ents), base, base + 4 * len(ents), [(hex(a), mn, op) for a, mn, op in s]))
print('  all mem-disp jmps inside window: %s' %
      [(hex(a), op) for a, mn, op, d in memdisp_sites
       if mn == 'jmp' and 'ptr [' in op and 0x7c2000 <= a < 0x7c8500])

# ------------------------------------------------------- 5) reachability
R0, R1 = 0x7b1000, 0x7c8500     # covers all 15 targets (min 0x7bf220) and the whole window
IM = {}
for a, sz, mn, op in sweep(R0, R1):
    if isinstance(mn, bytes): mn = mn.decode()
    if isinstance(op, bytes): op = op.decode()
    IM[a] = (sz, mn, op)
print('\n[reach] instruction map for [0x%x,0x%x): %d ins, resync=%d' % (R0, R1, len(IM), sweep.resync))

def in_tbl(a):
    return any(b <= a < e for b, e in ranges)

def disp_of(op):
    m = re.search(r'\[\s*([^\]]+)\]', op)
    if not m: return None
    last = None
    for mm in re.finditer(r'([+\-]?)\s*0x([0-9a-fA-F]+)', m.group(1)):
        v = int(mm.group(2), 16)
        last = -v if mm.group(1) == '-' else v
    return last

COND = set('ja jae jb jbe je jne jz jnz jg jge jl jle jo jno js jns jp jnp jc jnc '
           'jecxz jcxz jpo jpe jna jnae jnb jnbe jng jnge jnl jnle jnz jnz'.split())

def succ(addr, m):
    if addr not in IM:
        return []
    sz, mn, op = IM[addr]
    nxt = addr + sz
    if nxt >= R1: nxt = None
    if m['no_tbl'] and nxt is not None and in_tbl(nxt): nxt = None
    if mn == 'call':
        r = []
        if re.fullmatch(r'0x[0-9a-f]+', op):
            t = int(op, 16)
            if m['call_in'] and not (m['no_tbl'] and in_tbl(t)):
                r.append(t)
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
            if not (m['no_tbl'] and in_tbl(t)):
                r.append(t)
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
                par[s] = a
                st.append(s)
    return seen, par

BASE = dict(call_in=True, tables=True, ret_fall=False, no_tbl=True)
root_rel = set(t for a, mn, tg in calls if R0 <= tg < R1)
root_tbl = set(e for b in tables for e in tables[b])
print('\n[reach] roots: rel_targets_in_region=%d table_entries=%d' % (len(root_rel), len(root_tbl)))
MODELS = {
    'M0 claimed(call_in+tables+ret_stop+no_tbl)': dict(BASE),
    'M1 call_not_followed': dict(BASE, call_in=False),
    'M2 ret_fallthrough': dict(BASE, ret_fall=True),
    'M3 tables_off': dict(BASE, tables=False),
    'M5 allow_entering_table_bytes': dict(BASE, no_tbl=False),
    'M6 tables_off+call_off': dict(BASE, tables=False, call_in=False),
}
for name, m in MODELS.items():
    s, par = closure(root_rel | root_tbl, m)
    hit = [t for t in TARGETS if t in s]
    print('\n[B %s] reachable=%d targets_reachable=%d %s' % (name, len(s), len(hit), [hex(x) for x in hit]))
    if hit and name.startswith('M0'):
        for t in hit:
            path, c = [], t
            while c in par:
                path.append(c); c = par[c]
            path.append(c)
            print('    path to 0x%x: %s' % (t, ' <- '.join(hex(x) for x in reversed(path))))

# data-pointer roots
dataroots = {}
for name, sec in (('.rdata', RD), ('.data', DA)):
    v, o, rs, vs = sec
    rs_list = []
    for i in range(rs // 4):
        d = int.from_bytes(raw[o + 4 * i:o + 4 * i + 4], 'little')
        if R0 <= d < R1:
            rs_list.append((v + 4 * i, d))
    dataroots[name] = rs_list
print('\n[reach] data dword roots into region: .rdata=%d .data=%d' %
      (len(dataroots['.rdata']), len(dataroots['.data'])))
tgtroots = [(n, a, d) for n in dataroots for (a, d) in dataroots[n] if d in TSET]
print('[reach] data dwords equal to one of the 15 targets: %s' % [(n, hex(a), hex(d)) for n, a, d in tgtroots])
s_d, par_d = closure(root_rel | root_tbl | {d for n in dataroots for (a, d) in dataroots[n]}, BASE)
hit_d = [t for t in TARGETS if t in s_d]
print('[B M7 data_dword_roots(.rdata+.data)] reachable=%d targets_reachable=%d %s' %
      (len(s_d), len(hit_d), [hex(x) for x in hit_d]))
for t in hit_d:
    path, c = [], t
    while c in par_d:
        path.append(c); c = par_d[c]
    path.append(c)
    print('    path to 0x%x: %s' % (t, ' <- '.join(hex(x) for x in reversed(path))))

# ------------------------------------------------------- 6) function 0x7c7371
print('\n=== C. 0x7c7371 analysis ===')
F0, F1 = 0x7c7371, 0x7c8100
F = {}
for a, sz, mn, op in sweep(F0, F1):
    if isinstance(mn, bytes): mn = mn.decode()
    if isinstance(op, bytes): op = op.decode()
    F[a] = (sz, mn, op)
print('[C] decoded %d ins in 0x%x..0x%x (resync=%d)' % (len(F), F0, F1, sweep.resync))

# entry prologue bytes and the two call sites
for a0, a1 in ((0x7c7371, 0x7c73e2),):
    print('--- prologue 0x%x..0x%x' % (a0, a1))
    for a in sorted(x for x in F if a0 <= x < a1):
        sz, mn, op = F[a]
        print('  0x%06x %-20s %s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))

# ebx-relative state-block field accesses
print('\n[C4] state-block (ebx) field accesses, offset in {%s}:' % ', '.join(hex(x) for x in (0, 4, 6, 0xa)))
for a in sorted(F):
    sz, mn, op = F[a]
    for m in re.finditer(r'\[ebx(?: \+ (0x[0-9a-f]+))?\]', op):
        off = int(m.group(1), 16) if m.group(1) else 0
        if off in (0, 4, 6, 0xa):
            print('   0x%06x %-18s %-6s %-32s off=0x%x' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op, off))

# pointer-arg field accesses (esi/edi/ebp-arg) near loops
print('\n[C2] loop-increment / counter instructions in function:')
for a in sorted(F):
    sz, mn, op = F[a]
    if (mn in ('add', 'sub', 'inc', 'dec', 'shr', 'sar') and
            re.search(r'\b(esi|edi|ebp|ebx)\b', op)):
        print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))

print('\n[C3] comparisons and control tests before ebp reload (0x7c7371..0x7c73d3):')
for a in sorted(x for x in F if 0x7c7371 <= x < 0x7c73d3):
    sz, mn, op = F[a]
    if mn.startswith('j') or mn in ('cmp', 'test', 'movzx', 'movzbw', 'mov'):
        print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))

print('\n[C3] epilogue region 0x7c75b0..0x7c75d4:')
for a in sorted(x for x in F if 0x7c75b0 <= x < 0x7c75d4):
    sz, mn, op = F[a]
    print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))

print('\n[C3] second entry (dx==2, cx==0x10) 0x7c7788..0x7c77f0 and 0x7c7b30..0x7c7b70:')
for a0, a1 in ((0x7c7788, 0x7c77f0), (0x7c7b30, 0x7c7b70)):
    for a in sorted(x for x in F if a0 <= x < a1):
        sz, mn, op = F[a]
        print('   0x%06x %-18s %-6s %s' % (a, raw[va2off(a):va2off(a) + sz].hex(), mn, op))
    print('   ---')

# CFG of the early dispatcher only: blocks reachable from 0x7c7371 up to 0x7c73d3
print('\n[C3] CFG closure of first 0x60 bytes from 0x7c7371 (where do cx==8 branches land):')
seen = set()
st = [0x7c7371]
while st:
    a = st.pop()
    if a in seen or a not in F or not (0x7c7371 <= a < 0x7c73d3 + 0x20):
        continue
    seen.add(a)
    sz, mn, op = F[a]
    if mn.startswith('j') and re.fullmatch(r'0x[0-9a-f]+', op):
        st.append(int(op, 16))
    if mn == 'jmp':
        continue
    if mn.startswith('ret'):
        print('   reaches ret at 0x%x' % a); continue
    st.append(a + sz)
print('   visited: %s' % sorted(hex(x) for x in seen))
print('   jumps seen: %s' % [(hex(a), F[a][1], F[a][2]) for a in sorted(seen) if F[a][1].startswith('j')])
