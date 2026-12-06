#!/usr/bin/env python3
# R254-A1 stage3: explain A10 numeric gap, inspect only_byte hits, A5 residuals, completeness scans.
import struct, json, re, random, bisect, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import *
PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
def P(*a): print(*a, flush=True)
raw = open(PATH, 'rb').read()
pe = pefile.PE(data=raw, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress + IB, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
img = bytearray(max(va + vs for _, va, vs, _, _ in secs) - IB)
SEC = {}
for nm, va, vs, rp, rs in secs:
    SEC[nm] = (va, va + vs)
    n = min(rs, vs) if (rs and vs) else 0
    if n: img[va - IB:va - IB + n] = raw[rp:rp + n]
def sec_of(va):
    for nm, (s, e) in SEC.items():
        if s <= va < e: return nm
def dword(va):
    o = va - IB
    return struct.unpack_from('<I', img, o)[0] if 0 <= o <= len(img) - 4 else None
def cstr(va, cap=256):
    o = va - IB
    if not (0 <= o < len(img)): return None
    e = img.find(b'\x00', o, min(len(img), o + cap))
    if e < 0: return None
    try: return bytes(img[o:e]).decode('ascii')
    except Exception: return None
def inr(va, nm):
    s, e = SEC[nm]; return s <= va < e
T0, T1 = SEC['.text']; RD0, RD1 = SEC['.rdata']
DT0, DT1 = SEC['.detour']

def col_at(p):
    col = dword(p)
    if not col or sec_of(col) is None: return None
    if dword(col) != 0: return None
    td = dword(col + 0xC)
    if td is None or sec_of(td) != '.data': return None
    n = cstr(td + 8)
    if not n or not n.startswith('.?A'): return None
    return col, td, n
POS = []; INFO = {}
for p in range(RD0, RD1 - 3, 4):
    r = col_at(p)
    if r: POS.append(p); INFO[p] = r
VOFF = {p + 4: dword(INFO[p][0] + 4) for p in POS}
def nslots(V):
    n = 0
    while inr(dword(V + 4 * n) or 0, '.text'): n += 1
    return n
SL = {V: nslots(V) for V in VOFF}
Vmap = set(SL)
P('COL count', len(POS), 'slots', sum(SL.values()))

# --- completeness of A1: stride-1 scan in .rdata ---
h1 = sum(1 for p in range(RD0, RD1 - 3) if col_at(p))
P('A1 stride-1 scan of .rdata: COL-valid positions=', h1, '(stride-4 =', len(POS), ')')
P('A1 COL struct section:', dict(collections.Counter(sec_of(INFO[p][0]) for p in POS)))
P('A1 COL+8 (cdOffset) !=0 count:', sum(1 for p in POS if dword(INFO[p][0] + 8) != 0))
P('A1 COL+0x10 (CHD) in .data count:', sum(1 for p in POS if sec_of(dword(INFO[p][0] + 0x10) or 0) == '.data'))
# slot-count agreement with extent lawA/lawB
ex = json.load(open('/home/t628/projects/ra2-campaign-forge/_r253_r17/m/extent.json'))
for key in ('lawA', 'lawB'):
    d = {int(k, 16): v for k, v in ex[key].items()}
    same = sum(1 for V in SL if d.get(V) == SL[V])
    P('slotcount match vs extent.%s: %d/%d ; keyset symdiff %d' % (key, same, len(SL), len(set(d) ^ Vmap)))

# --- A5 residuals ---
COLADDRS = set(INFO[p][0] for p in POS)
rest = []
eqcol_ok = 0; eqcol_bad = 0
for p in POS:
    V = p + 4; t = V + 4 * SL[V]; v = dword(t)
    i = bisect.bisect_right(POS, p)
    nxt = INFO[POS[i]][0] if i < len(POS) else None
    if v in COLADDRS:
        if v == nxt: eqcol_ok += 1
        else: eqcol_bad += 1
    if v != 0 and v not in COLADDRS:
        rest.append((hex(t), hex(v), sec_of(v), hex(V)))
P('A5 eq-COL terminator that IS the immediate-next table COL:', eqcol_ok, '| is some other COL:', eqcol_bad)
P('A5 residual non-zero non-COL terminators:', len(rest))
P('A5 residuals:', rest)
P('A5 residual section hist:', collections.Counter(r[2] for r in rest))
# A6 restated with A5 metric under slots+1
c1 = 0
for p in POS:
    V = p + 4; t = V + 4 * (SL[V] + 1); v = dword(t)
    if v in COLADDRS: c1 += 1
P('A6 alt metric: terminator value (at slots+1) in COL addr set:', c1)
# how many tables followed immediately (dist 0) actually have that next COL as their terminator value
d0 = 0
for p in POS:
    i = bisect.bisect_left(POS, p + 4 + 4 * SL[p + 4])
    if i < len(POS) and POS[i] == p + 4 + 4 * SL[p + 4]: d0 += 1
P('A6 distance-0 tables:', d0)

# --- A10 variant attempts ---
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False; md.skipdata = True
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
MEMRE = re.compile(r'^dword ptr \[([a-z0-9]+)((?: [+-] (?:0x[0-9a-f]+|\d+)))?(?: \+ [a-z0-9]+ \* \d)?\], (0x[0-9a-f]+)$')
OKB = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi'}
GPRN = {'eax': 0, 'ecx': 1, 'edx': 2, 'ebx': 3, 'esp': 4, 'ebp': 5, 'esi': 6, 'edi': 7}
def sweep(lo, hi, bases, allow_index, imm_ok):
    txt = bytes(img[lo - IB:hi - IB]); res = []
    st = 0; CH = 65536
    while st < len(txt):
        buf = txt[st:st + CH + 16]; last = st
        for (a, sz, mn, ops) in md.disasm_lite(buf, lo + st):
            o = a - lo
            if o >= st + CH: break
            last = o + sz
            if mn != 'mov': continue
            m = MEMRE.match(ops)
            if not m: continue
            if m.group(1) not in bases: continue
            if m.group(3) and not allow_index: continue
            imm = int(m.group(3), 16)
            if not imm_ok(imm): continue
            disp = 0
            if m.group(2):
                s2 = m.group(2).strip(); neg = s2[0] == '-'; b = s2[1:].strip()
                disp = (int(b[2:], 16) if b.startswith('0x') else int(b))
                if neg: disp = -disp
            # certify
            g = list(md2.disasm(bytes(img[a - IB:a - IB + 16]), a, count=1))
            if not g: continue
            i = g[0]
            if i.id != X86_INS_MOV or len(i.operands) != 2: continue
            o0, o1 = i.operands
            if o0.type != X86_OP_MEM or o1.type != X86_OP_IMM: continue
            if o0.mem.base == 0 or o0.mem.index != 0: continue
            if o1.imm != imm or o0.mem.disp != disp: continue
            res.append((a, imm, disp))
        st = last if last > st else st + 1
    return res
def summ(tag, res):
    cov = set(r[1] for r in res)
    hit = sum(1 for r in res if VOFF.get(r[1]) == r[2])
    P('%-34s n=%4d covers=%4d disp==voff=%4d (%.2f%%)' % (tag, len(res), len(cov), hit,
      100.0 * hit / max(1, len(res))))
    return len(res), len(cov), hit
ALL = set(GPRN)
A = sweep(T0, T1, OKB, False, lambda i: i in Vmap)
summ('text + regs(not esp/ebp) [A10 spec]', A)
summ('text + esp/ebp only', sweep(T0, T1, {'esp', 'ebp'}, False, lambda i: i in Vmap))
summ('text + all bases', sweep(T0, T1, ALL, False, lambda i: i in Vmap))
summ('text + all bases + index', sweep(T0, T1, ALL, True, lambda i: i in Vmap))
summ('text+detour, regs(not esp/ebp)', sweep(T0, T1, OKB, False, lambda i: i in Vmap) +
     sweep(DT0, DT1, OKB, False, lambda i: i in Vmap))
summ('text, imm in .rdata range', sweep(T0, T1, OKB, False, lambda i: RD0 <= i < RD1))
summ('text, imm in [.rdata,.data) vtable-ish', sweep(T0, T1, OKB, False, lambda i: RD0 <= i < RD1 and (i - RD0) % 4 == 0))
DET = sweep(DT0, DT1, OKB, False, lambda i: i in Vmap)
P('detour-only stores:', len(DET), [hex(x[0]) for x in DET[:5]])
summ('detour-only', DET)

# --- the 10 only_byte hits ---
OB = [(0x40e396, 0x7e1b0c), (0x4f2176, 0x7ea604), (0x52acb2, 0x7e1b0c), (0x52ae26, 0x7e1b0c),
      (0x535a60, 0x7e1668), (0x556510, 0x7ed0a4), (0x5b3fbf, 0x7e1b0c), (0x5b469f, 0x7e1b0c)]
P('')
for a, imm in OB[:8]:
    P('onlybyte %08x imm=%08x bytes@%08x: %s' % (a, imm, a - 8, bytes(img[a - 8 - IB:a - IB + 10]).hex()))
P('onlybyte in .text?', [(hex(a), sec_of(a)) for a, _ in OB])
# is a covered by any linear-sweep instruction boundary set?
bd = set()
txt = bytes(img[T0 - IB:T1 - IB]); st = 0
while st < len(txt):
    buf = txt[st:st + 65536 + 16]; last = st
    for (a, sz, mn, ops) in md.disasm_lite(buf, T0 + st):
        o = a - T0
        if o >= st + 65536: break
        bd.add(a); last = o + sz
    st = last if last > st else st + 1
P('onlybyte addrs that are insn starts in linear sweep:',
  [(hex(a), a in bd) for a, _ in OB])
# tables covered only by the 8 byte-hits?
covA = set(r[1] for r in A)
P('tables seen only in byte-detector:', sorted(hex(x) for x in set(i for _, i in OB) - covA))
# which tables lack a store
P('tables with NO store:', len(Vmap - covA))
lacks = sorted(Vmap - covA)
P('lacks sample:', [(hex(V), nslots(V)) for V in lacks[:12]])
P('lacks slot hist:', collections.Counter(nslots(V) for V in lacks).most_common(8))
