#!/usr/bin/env python3
# R254-A1 stage4: A10 variant matrix, opcode-pattern detector, only_byte false-positive proof, A6 residue.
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
    try: return bytes(img[o:e]).decode('ascii') if e >= 0 else None
    except Exception: return None
def inr(va, nm):
    s, e = SEC[nm]; return s <= va < e
T0, T1 = SEC['.text']; RD0, RD1 = SEC['.rdata']; DT0, DT1 = SEC['.detour']
pos = []; INFO = {}
for p in range(RD0, RD1 - 3, 4):
    col = dword(p)
    if not col or not inr(col, '.rdata') or dword(col) != 0: continue
    td = dword(col + 0xC)
    if td is None or sec_of(td) != '.data': continue
    n = cstr(td + 8)
    if not n or not n.startswith('.?A'): continue
    pos.append(p); INFO[p] = (col, td, n)
VOFF = {p + 4: dword(INFO[p][0] + 4) for p in pos}
def ns(V):
    n = 0
    while inr(dword(V + 4 * n) or 0, '.text'): n += 1
    return n
SL = {V: ns(V) for V in VOFF}
Vmap = set(SL); COLADDRS = set(INFO[p][0] for p in pos)
text = bytes(img[T0 - IB:T1 - IB])
P('V', len(Vmap), 'COL', len(COLADDRS), 'slots', sum(SL.values()))

# ---- A6 residue ----
d0 = 0; dists = collections.Counter()
for p in pos:
    t = p + 4 + 4 * SL[p + 4]
    i = bisect.bisect_left(pos, t)
    if i < len(pos): dists[pos[i] - t] += 1
    if i < len(pos) and pos[i] == t: d0 += 1
P('A6 dist0', d0, 'hist', dists.most_common(8))
P('A6 nonzero-dist tables:', sum(v for k, v in dists.items() if k))
gap = sorted((dist, hex(p + 4)) for p in pos for dist in [0] )
# non-zero distance detail
nz = []
for p in pos:
    t = p + 4 + 4 * SL[p + 4]
    i = bisect.bisect_left(pos, t)
    if i < len(pos) and pos[i] != t:
        nz.append((pos[i] - t, hex(t), hex(dword(t))))
P('A6 nonzero-dist sample:', sorted(nz)[:6], '...', sorted(nz)[-4:])

# ---- instruction boundaries (linear sweep, skipdata) ----
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False; md.skipdata = True
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
BND = {}
def sweep_bounds(lo, hi):
    txt = bytes(img[lo - IB:hi - IB]); st = 0; CH = 65536
    while st < len(txt):
        buf = txt[st:st + CH + 16]; last = st
        for (a, sz, mn, ops) in md.disasm_lite(buf, lo + st):
            o = a - lo
            if o >= st + CH: break
            BND[a] = sz; last = o + sz
        st = last if last > st else st + 1
sweep_bounds(T0, T1)
P('insn boundaries:', len(BND), 'coverage bytes:', sum(BND.values()), 'of', T1 - T0)

# ---- detector: c7 /0 opcode-pattern (byte level, no boundary check) ----
def c7_scan(noconds=True):
    hits = []
    for i in range(len(text) - 6):
        if text[i] != 0xc7: continue
        m = text[i + 1]
        if (m >> 3) & 7: continue          # reg field must be 0
        mod = m >> 6; rm = m & 7
        if mod == 3: continue
        base = rm
        if mod == 0 and rm == 5: base = 5      # disp32, no base -> absolute
        if mod == 0 and rm == 4: extra = 1
        else: extra = 0
        dsz = {0: 0, 1: 1, 2: 4}[mod] if not (mod == 0 and rm == 5) else 4
        p = i + 2 + extra + dsz
        if p + 4 > len(text): continue
        imm = struct.unpack_from('<I', text, p)[0]
        if imm in Vmap: hits.append((T0 + i, base, mod, imm))
    return hits
C7 = c7_scan()
P('c7/0 byte-pattern hits with imm in Vmap:', len(C7),
  '| at instruction start:', sum(1 for h in C7 if h[0] in BND),
  '| interior:', sum(1 for h in C7 if h[0] not in BND))
P('c7 hits distinct targets:', len(set(h[3] for h in C7)))
C7s = [h for h in C7 if h[0] in BND]
P('c7-at-start distinct targets:', len(set(h[3] for h in C7s)))
# same but require base not esp/ebp
C7b = [h for h in C7 if h[1] not in (4, 5)]
P('c7 non-stack-base hits:', len(C7b), 'at start:', sum(1 for h in C7b if h[0] in BND),
  'targets', len(set(h[3] for h in C7b)))

# ---- detector: any-instruction immediate equal to vtable VA (not just mov w/ mem dst) ----
MEMRE = re.compile(r'^dword ptr \[([a-z0-9]+)((?: [+-] (?:0x[0-9a-f]+|\d+)))?(?: \+ [a-z0-9]+ \* \d)?\], (0x[0-9a-f]+)$')
ALLIMM = re.compile(r', (0x[0-9a-f]+)$')
OKB = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi'}
GPRs = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'esp', 'ebp'}
def full_sweep(bases, allow_index, immok, mnfilter=None, lo=T0, hi=T1):
    txt = bytes(img[lo - IB:hi - IB]); res = []; st = 0; CH = 65536
    while st < len(txt):
        buf = txt[st:st + CH + 16]; last = st
        for (a, sz, mn, ops) in md.disasm_lite(buf, lo + st):
            o = a - lo
            if o >= st + CH: break
            last = o + sz
            if mnfilter and mn != mnfilter: continue
            m = MEMRE.match(ops)
            if not m: continue
            if m.group(1) not in bases: continue
            if m.group(3) and not allow_index: continue
            imm = int(m.group(3), 16)
            if not immok(imm): continue
            disp = 0
            if m.group(2):
                s2 = m.group(2).strip(); neg = s2[0] == '-'; b = s2[1:].strip()
                disp = int(b[2:], 16) if b.startswith('0x') else int(b)
                if neg: disp = -disp
            res.append((a, imm, disp))
        st = last if last > st else st + 1
    return res
def summ(tag, res):
    cov = set(r[1] for r in res)
    hit = sum(1 for r in res if VOFF.get(r[1]) == r[2])
    P('%-38s n=%4d covers=%4d disp==voff=%4d (%.2f%%) disp0=%d' % (
        tag, len(res), len(cov), hit, 100.0 * hit / max(1, len(res)),
        sum(1 for r in res if r[2] == 0)))
    return len(res), len(cov), hit
A = full_sweep(OKB, False, lambda i: i in Vmap, 'mov')
summ('mov, non-stack base [A10 spec]', A)
summ('mov, non-stack base, imm in COLset', full_sweep(OKB, False, lambda i: i in COLADDRS, 'mov'))
summ('mov, non-stack, imm vtable|COL', full_sweep(OKB, False, lambda i: i in Vmap or i in COLADDRS, 'mov'))
summ('mov, all bases', full_sweep(GPRs, False, lambda i: i in Vmap, 'mov'))
summ('mov, all bases+index', full_sweep(GPRs, True, lambda i: i in Vmap, 'mov'))
summ('mov, non-stack, imm->.text dword', full_sweep(OKB, False, lambda i: inr(dword(i) or 0, '.text'), 'mov'))
summ('mov, non-stack, imm in .rdata', full_sweep(OKB, False, lambda i: RD0 <= i < RD1, 'mov'))
summ('mov, non-stack, imm in [.rdata,.rdata+vsize) 4-al', full_sweep(OKB, False, lambda i: RD0 <= i < RD1, 'mov'))
summ('mov, non-stack, text+detour', A + full_sweep(OKB, False, lambda i: i in Vmap, 'mov', DT0, DT1))
summ('mov, non-stack, imm==V or V-4', full_sweep(OKB, False, lambda i: i in Vmap or (i + 4) in Vmap, 'mov'))

# ---- A6 nonzero-dist residue already printed; A5 zero-value tables ----
P('')
P('A5 zero-terminator tables:', sum(1 for p in pos if dword(p + 4 + 4 * SL[p + 4]) == 0))

# ---- only_byte 10 hits: prove interior ----
OB = [(0x40e396, 0x7e1b0c), (0x4f2176, 0x7ea604), (0x52acb2, 0x7e1b0c), (0x52ae26, 0x7e1b0c),
      (0x535a60, 0x7e1668), (0x556510, 0x7ed0a4), (0x5b3fbf, 0x7e1b0c), (0x5b469f, 0x7e1b0c)]
P('')
P('only_byte hits vs instruction boundaries:')
bd = sorted(BND)
for a, imm in OB:
    i = bisect.bisect_right(bd, a) - 1
    if i < 0: P(hex(a), 'no preceding'); continue
    s = bd[i]
    if a < s + BND[s]:
        g = list(md2.disasm(bytes(img[s - IB:s - IB + 16]), s, count=1))
        P('  %08x imm=%08x INTERIOR of insn %08x (%s %s, %d bytes; offset +%d)' % (
            a, imm, s, g[0].mnemonic if g else '?', g[0].op_str if g else '?', BND[s], a - s))
    else:
        P('  %08x imm=%08x is insn START (size %d)' % (a, imm, BND[a]))
