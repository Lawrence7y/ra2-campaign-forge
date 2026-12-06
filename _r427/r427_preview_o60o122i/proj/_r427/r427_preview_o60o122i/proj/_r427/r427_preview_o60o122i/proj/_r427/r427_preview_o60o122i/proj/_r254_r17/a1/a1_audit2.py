#!/usr/bin/env python3
# R254-A1 detector v2: byte-pattern certification of imm stores + cross-check vs linear sweep + objdump.
import struct, json, re, random, bisect, collections, hashlib, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import (X86_OP_MEM, X86_OP_IMM, X86_INS_MOV,
                                X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX,
                                X86_REG_ESI, X86_REG_EDI, X86_REG_ESP, X86_REG_EBP)
PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
R = {}
def P(*a): print(*a, flush=True)

raw = open(PATH, 'rb').read()
pe = pefile.PE(data=raw, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress + IB, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
maxend = max(va + vs for _, va, vs, _, _ in secs)
img = bytearray(maxend - IB)
for nm, va, vs, rp, rs in secs:
    n = min(rs, vs) if (rs and vs) else 0
    if n: img[va - IB:va - IB + n] = raw[rp:rp + n]
SEC = {nm: (va, va + vs) for nm, va, vs, _, _ in secs}
def sec_of(va):
    for nm, (s, e) in SEC.items():
        if s <= va < e: return nm
    return None
def dword(va):
    o = va - IB
    if o < 0 or o + 4 > len(img): return None
    return struct.unpack_from('<I', img, o)[0]
def cstr(va, cap=256):
    o = va - IB
    if o < 0 or o >= len(img): return None
    e = img.find(b'\x00', o, min(len(img), o + cap))
    if e < 0: return None
    try: return bytes(img[o:e]).decode('ascii')
    except Exception: return None
def inr(va, nm): s, e = SEC[nm]; return s <= va < e
T0, T1 = SEC['.text']; RD0, RD1 = SEC['.rdata']
text = bytes(img[T0 - IB:T1 - IB])

# ---- vtable set (independent: COL parse over .rdata) ----
POS = []; INFO = {}
for p in range(RD0, RD1 - 3, 4):
    col = dword(p)
    if not col or not (IB <= col < maxend): continue
    if dword(col) != 0: continue
    if not (inr(col + 0xC, '.rdata') or inr(col + 0xC, '.data')): continue
    td = dword(col + 0xC)
    if td is None or sec_of(td) != '.data': continue
    n = cstr(td + 8)
    if not n or not n.startswith('.?A'): continue
    POS.append(p); INFO[p] = (col, td, n)
Vset = [p + 4 for p in POS]
VOFF = {p + 4: dword(INFO[p][0] + 4) for p in POS}
def nslots(V):
    n = 0; a = V
    while True:
        d = dword(a)
        if d is None or not inr(d, '.text'): break
        n += 1; a += 4
    return n
SL = {V: nslots(V) for V in Vset}
Vmap = set(SL)
P('vtable set:', len(Vset), 'slots total:', sum(SL.values()))

# ---- detector A: linear sweep with skipdata ----
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False; md.skipdata = True
MEMRE = re.compile(r'^dword ptr \[([a-z0-9]+)((?: [+-] 0x[0-9a-f]+)|(?: [+-] \d+))?\], (0x[0-9a-f]+)$')
OKB = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi'}
def parse_disp(s2):
    if not s2: return 0
    s2 = s2.strip()
    neg = s2.startswith('-')
    body = s2[1:].strip()
    v = int(body[2:], 16) if body.startswith('0x') else int(body)
    return -v if neg else v
cands = []
CH = 64 * 1024; start = 0; resync = 0; ninsn = 0
while start < len(text):
    buf = text[start:start + CH + 16]; last = start
    for (a, sz, mn, ops) in md.disasm_lite(buf, T0 + start):
        o = a - T0
        if o >= start + CH: break
        last = o + sz; ninsn += 1
        if mn != 'mov': continue
        m = MEMRE.match(ops)
        if not m or m.group(1) not in OKB: continue
        imm = int(m.group(3), 16)
        if imm in Vmap: cands.append((a, parse_disp(m.group(2)), imm))
    if last <= start: resync += 1; start += 1
    else: start = last
P('sweep insns:', ninsn, 'resync:', resync, 'raw cands:', len(cands))

md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
MB = (X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX, X86_REG_ESI, X86_REG_EDI)
GPR = {X86_REG_EAX: 'eax', X86_REG_EBX: 'ebx', X86_REG_ECX: 'ecx', X86_REG_EDX: 'edx',
       X86_REG_ESI: 'esi', X86_REG_EDI: 'edi', X86_REG_ESP: 'esp', X86_REG_EBP: 'ebp'}
def certify(a, disp, imm):
    g = list(md2.disasm(bytes(img[a - IB:a - IB + 16]), a, count=1))
    if not g: return None
    i = g[0]
    if i.id != X86_INS_MOV or len(i.operands) != 2: return None
    o0, o1 = i.operands
    if o0.type != X86_OP_MEM or o1.type != X86_OP_IMM: return None
    if o0.mem.base not in MB or o0.mem.index != 0: return None
    if o1.imm != imm or o0.mem.disp != disp: return None
    return i.size
S_sweep = {}
for (a, disp, imm) in cands:
    if certify(a, disp, imm) is not None:
        S_sweep[a] = (imm, disp)
P('S_sweep certified:', len(S_sweep))

# ---- detector B: byte-pattern of the VA + capstone re-decode from candidate starts ----
# possible encoding lengths for mov dword ptr [reg(+disp)], imm32 : 6 (mod00/[reg]), 7 (mod01), 10 (mod10)
PREF = [b'', b'\x66', b'\xf2', b'\xf3', b'\x2e', b'\x3e', b'\x64', b'\x65', b'\x67', b'\x66\xf2', b'\x67\x66']
BF = Cs(CS_ARCH_X86, CS_MODE_32); BF.detail = True
S_byte = {}
for V in Vset:
    pat = struct.pack('<I', V)
    o = text.find(pat)
    while o >= 0:
        va = T0 + o  # imm field begins here
        for L in (6, 7, 8, 9, 10, 11):
            for pr in PREF:
                s = va + 4 - L - len(pr)
                if s < T0: continue
                g = list(BF.disasm(bytes(img[s - IB:s - IB + 24]), s, count=1))
                if not g: continue
                i = g[0]
                if i.address + i.size != va + 4: continue
                if i.id != X86_INS_MOV or len(i.operands) != 2: continue
                x0, x1 = i.operands
                if x0.type != X86_OP_MEM or x1.type != X86_OP_IMM: continue
                if x0.mem.base not in MB or x0.mem.index != 0: continue
                if x1.imm != V: continue
                S_byte.setdefault(s, (V, x0.mem.disp, i.size))
                break
        o = text.find(pat, o + 1)
P('S_byte certified:', len(S_byte))
onlyS = sorted(set(S_sweep) - set(S_byte)); onlyB = sorted(set(S_byte) - set(S_sweep))
inter = set(S_sweep) & set(S_byte)
P('inter:', len(inter), 'only_sweep:', len(onlyS), 'only_byte:', len(onlyB))
P('only_sweep sample:', [(hex(a), hex(S_sweep[a][0]), S_sweep[a][1]) for a in onlyS[:8]])
P('only_byte  sample:', [(hex(a), hex(S_byte[a][0]), S_byte[a][1]) for a in onlyB[:8]])
P('only_byte disp distribution:', collections.Counter(S_byte[a][1] for a in onlyB).most_common(8))
P('only_sweep disp distribution:', collections.Counter(S_sweep[a][1] for a in onlyS).most_common(8))

# ---- detector C: objdump (intel) ground truth ----
S_obj = {}
ABS = 0
OBJRE = re.compile(r'^\s*([0-9a-f]+):\t[^\t]*\tmov\s+DWORD PTR (?:ds:)?(?:\[([a-z0-9]+)([+-]0x[0-9a-f]+)?\]|(0x[0-9a-f]+)),\s*(0x[0-9a-f]+)$')
try:
    nlines = nmov = 0
    for ln in open('/tmp/a1_objdump_mov.txt'):
        nlines += 1
        m = OBJRE.match(ln.rstrip('\n'))
        if not m: continue
        nmov += 1
        imm = int(m.group(5), 16)
        if imm not in Vmap: continue
        if m.group(2) is None:
            ABS += 1; continue
        if m.group(2) not in OKB: continue
        disp = int(m.group(3), 16) if m.group(3) else 0
        S_obj[int(m.group(1), 16)] = (imm, disp)
    P('objdump lines:', nlines, 'parsed mov-dword-ptr:', nmov, 'absolute-addr stores to vtable VA:', ABS)
except FileNotFoundError:
    P('objdump file missing')
P('S_obj (objdump) certified:', len(S_obj))
if S_obj:
    ok = set(S_obj)
    P('objdump vs sweep: inter', len(ok & set(S_sweep)), 'only_obj', len(ok - set(S_sweep)),
      'only_sweep', len(set(S_sweep) - ok))
    P('objdump vs byte : inter', len(ok & set(S_byte)), 'only_obj', len(ok - set(S_byte)),
      'only_byte', len(set(S_byte) - ok))
    P('objdump target set vs S_sweep target set symdiff:',
      len(set(v[0] for v in S_obj.values()) ^ set(v[0] for v in S_sweep.values())))

def report(name, S):
    if not S: return None
    cov = set(v[0] for v in S.values())
    hit = sum(1 for a, v in S.items() if v[1] == VOFF[v[0]])
    p4 = sum(1 for a, v in S.items() if v[1] == VOFF[v[0]] + 4)
    d0 = sum(1 for a, v in S.items() if v[1] == 0)
    keys = sorted(SL)
    vl = [VOFF[k] for k in keys]
    rng = random.Random(424242); fr = []
    for _ in range(1000):
        perm = vl[:]; rng.shuffle(perm)
        mp = dict(zip(keys, perm))
        fr.append(sum(1 for a, v in S.items() if v[1] == mp[v[0]]) / len(S))
    P('%s stores=%d covers=%d disp==voff=%d (%.2f%%) disp==voff+4=%d (%.2f%%) disp==0=%d shuffle_mean=%.4f range[%.4f,%.4f]'
      % (name, len(S), len(cov), hit, 100.0 * hit / len(S), p4, 100.0 * p4 / len(S), d0,
         sum(fr) / len(fr), min(fr), max(fr)))
    return dict(stores=len(S), covers=len(cov), voff_hit=hit, pct=100.0 * hit / len(S),
                voffp4=p4, disp0=d0, shuffle=sum(fr) / len(fr), smin=min(fr), smax=max(fr))
out = {}
out['sweep'] = report('S_sweep', S_sweep)
out['byte'] = report('S_byte ', S_byte)
out['inter'] = report('S_inter', {a: S_sweep[a] for a in inter})
out['objdump'] = report('S_obj  ', S_obj)
out['only_byte'] = report('S_onlyB', {a: S_byte[a][:2] for a in onlyB})
# union reported for reference only
U = dict(S_byte); U.update(S_sweep)
out['union'] = report('S_union', {a: U[a][:2] for a in U})
json.dump(out, open('/home/t628/projects/ra2-campaign-forge/_r254_r17/a1/a10_variants.json', 'w'), indent=1)
# dump objdump-only addresses with raw bytes context for manual proof
with open('/home/t628/projects/ra2-campaign-forge/_r254_r17/a1/objdump_only.txt', 'w') as f:
    for a in sorted(ok - set(S_sweep))[:40] if S_obj else []:
        f.write('%08x imm=%08x disp=%x bytes=%s\n' % (a, S_obj[a][0], S_obj[a][1],
                bytes(img[a - IB:a - IB + 12]).hex()))
P('written a10_variants.json')
