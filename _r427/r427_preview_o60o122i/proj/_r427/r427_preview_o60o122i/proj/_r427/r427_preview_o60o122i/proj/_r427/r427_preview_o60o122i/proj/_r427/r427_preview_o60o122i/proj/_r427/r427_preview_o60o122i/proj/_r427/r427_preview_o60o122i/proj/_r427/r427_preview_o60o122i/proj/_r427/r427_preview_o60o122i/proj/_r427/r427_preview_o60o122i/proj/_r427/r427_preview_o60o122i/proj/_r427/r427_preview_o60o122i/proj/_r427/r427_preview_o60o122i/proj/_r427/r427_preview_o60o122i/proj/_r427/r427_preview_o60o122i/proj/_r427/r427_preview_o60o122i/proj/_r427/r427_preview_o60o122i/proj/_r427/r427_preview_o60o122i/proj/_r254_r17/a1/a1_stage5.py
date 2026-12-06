#!/usr/bin/env python3
# R254-A1 stage5: full c7 decomposition, inclusion-rule matrix, target-count reconciliation, voff outliers.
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
BND = {}
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False; md.skipdata = True
def bounds(lo, hi):
    txt = bytes(img[lo - IB:hi - IB]); st = 0
    while st < len(txt):
        buf = txt[st:st + 65552]; last = st
        for (a, sz, mn, ops) in md.disasm_lite(buf, lo + st):
            o = a - lo
            if o >= st + 65536: break
            BND[a] = sz; last = o + sz
        st = last if last > st else st + 1
bounds(T0, T1)
P('text boundaries', len(BND))

REGNAME = {0: 'eax', 1: 'ecx', 2: 'edx', 3: 'ebx', 4: 'esp', 5: 'ebp', 6: 'esi', 7: 'edi'}
# decode every c7/0 that is an instruction start
C7 = []
for a, sz in BND.items():
    b = bytes(img[a - IB:a - IB + 12])
    if b[0] != 0xc7: continue
    m = b[1]
    if (m >> 3) & 7: continue
    mod = m >> 6; rm = m & 7
    if mod == 3: continue
    hasidx = (rm == 4)
    if mod == 0 and rm == 5:
        disp = 4; dsz = 4; base = 'none'
    elif hasidx:
        sib = b[2]; base = REGNAME[sib & 7]; idx = (sib >> 3) & 7
        if mod == 0 and (sib & 7) == 5: base = 'none'; dsz = 4
        else: dsz = {0: 0, 1: 1, 2: 4}[mod]
        hasidx = idx != 4
    else:
        base = REGNAME[rm]; dsz = {0: 0, 1: 1, 2: 4}[mod]
    p0 = 2 + (1 if (rm == 4) else 0) + dsz
    if p0 + 4 > len(b): continue
    imm = struct.unpack_from('<I', b, p0)[0]
    dval = 0
    if dsz == 1: dval = struct.unpack_from('<b', b, 2 + (1 if rm == 4 else 0))[0]
    elif dsz == 4: dval = struct.unpack_from('<i', b, 2 + (1 if rm == 4 else 0))[0]
    C7.append(dict(a=a, base=base, idx=hasidx, disp=dval, imm=imm, size=sz))
P('c7/0 mov-mem stores at insn starts:', len(C7))
P('  imm in Vmap:', sum(1 for c in C7 if c['imm'] in Vmap))
P('  imm in COLset:', sum(1 for c in C7 if c['imm'] in COLADDRS))
P('  imm in Vmap+COL:', sum(1 for c in C7 if c['imm'] in Vmap or c['imm'] in COLADDRS))
P('  imm in .rdata:', sum(1 for c in C7 if RD0 <= c['imm'] < RD1))
P('  base hist:', collections.Counter(c['base'] for c in C7))
P('  index hist:', collections.Counter(c['idx'] for c in C7))

def shuff(S, seed=424242):
    keys = sorted(SL); vl = [VOFF[k] for k in keys]
    rng = random.Random(seed); fr = []
    for _ in range(1000):
        pr = vl[:]; rng.shuffle(pr); mp = dict(zip(keys, pr))
        fr.append(sum(1 for c in S if c['disp'] == mp[c['imm']]) / len(S))
    return sum(fr) / len(fr), min(fr), max(fr)

def rule(tag, pred, S=None):
    S = [c for c in C7 if pred(c)] if S is None else S
    if not S: P('%-52s n=0' % tag); return None
    cov = set(c['imm'] for c in S)
    hit = sum(1 for c in S if VOFF.get(c['imm']) == c['disp'])
    p4 = sum(1 for c in S if VOFF.get(c['imm'], -99) + 4 == c['disp'])
    sh = shuff(S)[0]
    P('%-52s n=%5d cov=%5d disp==voff=%5d (%.2f%%) voff+4=%d (%.2f%%) shuf=%.3f' % (
        tag, len(S), len(cov), hit, 100.0 * hit / len(S), p4, 100.0 * p4 / len(S), sh))
    return dict(n=len(S), cov=len(cov), hit=hit, pct=100.0 * hit / len(S), p4=p4, shuf=sh)

P('')
NOSTK = lambda c: c['base'] not in ('esp', 'ebp', 'none')
res = {}
res['spec'] = rule('imm in Vmap, base not stack, no index', lambda c: c['imm'] in Vmap and NOSTK(c) and not c['idx'])
rule('imm in Vmap, base not stack, allow index', lambda c: c['imm'] in Vmap and NOSTK(c))
rule('imm in Vmap, all bases, no index', lambda c: c['imm'] in Vmap and not c['idx'])
rule('imm in Vmap, all bases, allow index', lambda c: c['imm'] in Vmap)
rule('imm in Vmap|COL, base not stack, no idx', lambda c: (c['imm'] in Vmap or c['imm'] in COLADDRS) and NOSTK(c) and not c['idx'])
rule('imm in .rdata, base not stack, no idx', lambda c: RD0 <= c['imm'] < RD1 and NOSTK(c) and not c['idx'])
rule('imm in .rdata, all bases, allow index', lambda c: RD0 <= c['imm'] < RD1)
rule('any imm, base not stack, no idx', lambda c: NOSTK(c) and not c['idx'])
# search: which (imm-domain, base rule) yields n=4394 or cov=1171?
P('')
for name, dom in [('Vmap', lambda i: i in Vmap), ('COL', lambda i: i in COLADDRS),
                  ('Vmap|COL', lambda i: i in Vmap or i in COLADDRS),
                  ('.rdata', lambda i: RD0 <= i < RD1),
                  ('.rdata|COL', lambda i: RD0 <= i < RD1),
                  ('intext-dword', lambda i: inr(dword(i) or 0, '.text'))]:
    for bn, bp in [('nostk', NOSTK), ('all', lambda c: True)]:
        for ix in (False, True):
            S = [c for c in C7 if dom(c['imm']) and bp(c) and (ix or not c['idx'])]
            if not S: continue
            cov = len(set(c['imm'] for c in S))
            if abs(len(S) - 4394) <= 80 or abs(cov - 1171) <= 12:
                P('CANDIDATE %-12s base=%-5s idx=%d -> n=%d cov=%d' % (name, bn, ix, len(S), cov))
# 3737 reconciliation
P('')
P('disp==voff for spec-set but counting disp==0 always as match:',
  sum(1 for c in C7 if c['imm'] in Vmap and NOSTK(c) and not c['idx'] and (c['disp'] == VOFF[c['imm']] or c['disp'] == 0)))
P('disp==voff, all bases allow idx:',
  sum(1 for c in C7 if c['imm'] in Vmap and c['disp'] == VOFF[c['imm']]))
P('disp==voff, .rdata-domain non-stack:',
  sum(1 for c in C7 if RD0 <= c['imm'] < RD1 and NOSTK(c) and not c['idx'] and VOFF.get(c['imm'], -1) == c['disp']))
P('unique (target,disp) pairs spec-set:', len(set((c['imm'], c['disp']) for c in C7 if c['imm'] in Vmap and NOSTK(c) and not c['idx'])))
P('unique (target,disp) all:', len(set((c['imm'], c['disp']) for c in C7 if c['imm'] in Vmap)))

# voff outliers
P('')
byname = collections.defaultdict(list)
for p in pos: byname[INFO[p][2]].append(p + 4)
for V in sorted(VOFF):
    if VOFF[V] > 100:
        P('outlier voff %d at %s name=%s group=%d' % (VOFF[V], hex(V), INFO[V - 4][2],
          len(byname[INFO[V - 4][2]])))
P('')
P('voff set:', sorted(set(VOFF.values())))
P('slots of the 344-slot table:', SL[0x7f5c70], 'name', INFO[0x7f5c70 - 4][2], 'voff', VOFF[0x7f5c70])
json.dump(res, open('/home/t628/projects/ra2-campaign-forge/_r254_r17/a1/a10_rules.json', 'w'), indent=1)
