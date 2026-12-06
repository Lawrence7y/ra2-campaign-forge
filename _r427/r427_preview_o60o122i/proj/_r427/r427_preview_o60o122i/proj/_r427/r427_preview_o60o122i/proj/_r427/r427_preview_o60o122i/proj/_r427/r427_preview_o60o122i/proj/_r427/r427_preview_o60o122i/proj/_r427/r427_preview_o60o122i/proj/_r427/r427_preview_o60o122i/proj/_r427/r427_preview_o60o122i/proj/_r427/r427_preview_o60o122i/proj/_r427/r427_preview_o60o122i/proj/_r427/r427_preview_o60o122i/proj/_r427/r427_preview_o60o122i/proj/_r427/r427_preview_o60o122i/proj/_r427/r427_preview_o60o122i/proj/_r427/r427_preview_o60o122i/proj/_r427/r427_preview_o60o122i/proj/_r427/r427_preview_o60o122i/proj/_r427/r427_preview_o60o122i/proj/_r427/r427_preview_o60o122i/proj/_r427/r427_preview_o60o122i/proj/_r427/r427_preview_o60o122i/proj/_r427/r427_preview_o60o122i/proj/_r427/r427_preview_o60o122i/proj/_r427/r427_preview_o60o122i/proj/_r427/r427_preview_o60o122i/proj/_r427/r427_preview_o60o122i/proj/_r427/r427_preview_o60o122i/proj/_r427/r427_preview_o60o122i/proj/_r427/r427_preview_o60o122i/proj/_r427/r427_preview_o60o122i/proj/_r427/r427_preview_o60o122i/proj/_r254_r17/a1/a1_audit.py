#!/usr/bin/env python3
# R254-A1 independent recomputation (read-only). Writes only _r254_r17/a1/.
import struct, json, re, random, bisect, hashlib, collections, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import (X86_OP_MEM, X86_OP_IMM, X86_INS_MOV,
                                X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX,
                                X86_REG_ESI, X86_REG_EDI)

PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
EXT  = '/home/t628/projects/ra2-campaign-forge/_r253_r17/m/extent.json'
OUTJ = '/home/t628/projects/ra2-campaign-forge/_r254_r17/a1/a1_report.json'
R = {}
def P(*a):
    print(*a, flush=True)

raw = open(PATH, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\x00').decode()
    secs.append((nm, s.VirtualAddress + IB, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
maxend = max(va + vs for _, va, vs, _, _ in secs)
img = bytearray(maxend - IB)
for nm, va, vs, rp, rs in secs:
    n = min(rs, vs) if (rs and vs) else 0
    if n: img[va - IB: va - IB + n] = raw[rp:rp + n]
IL = len(img)
SEC = {nm: (va, va + vs) for nm, va, vs, _, _ in secs}
def sec_of(va):
    for nm, (s, e) in SEC.items():
        if s <= va < e: return nm
    return None
def dword(va):
    o = va - IB
    if o < 0 or o + 4 > IL: return None
    return struct.unpack_from('<I', img, o)[0]
def cstr(va, cap=256):
    o = va - IB
    if o < 0 or o >= IL: return None
    e = img.find(b'\x00', o, min(IL, o + cap))
    if e < 0: return None
    try: return bytes(img[o:e]).decode('ascii')
    except Exception: return None
def inr(va, nm): s, e = SEC[nm]; return s <= va < e

T0, T1 = SEC['.text']; RD0, RD1 = SEC['.rdata']; D0, D1 = SEC['.data']
P('sha256', sha, 'filelen', len(raw))
P('sections', {k: (hex(v[0]), hex(v[1])) for k, v in SEC.items()})

# ---------- COL parsing ----------
def col_parse(p, td_secs=('.data', '.rdata')):
    """p = position of COL pointer slot; return (col, td, name) or None"""
    col = dword(p)
    if col is None or not (IB <= col < maxend): return None
    if dword(col) != 0: return None
    if not inr(col + 0xC, '.rdata') and not inr(col + 0xC, '.data'): return None
    td = dword(col + 0xC)
    if td is None: return None
    ts = sec_of(td)
    if ts not in td_secs: return None
    name = cstr(td + 8)
    if not name or not name.startswith('.?A'): return None
    return col, td, name

POS = []            # COL pointer positions
INFO = {}           # p -> (col, td, name)
td_sec_counter = collections.Counter()
for p in range(RD0, RD1 - 3, 4):
    r = col_parse(p)
    if r:
        POS.append(p); INFO[p] = r
        td_sec_counter[sec_of(r[1])] += 1
POS.sort()
P('')
P('A1 raw hit positions (COL-ptr slots in .rdata):', len(POS), 'unique:', len(set(POS)))
P('A1 COL-pointer-alignment: all 4-aligned:', all(p % 4 == 0 for p in POS))
P('A1 TD section distribution:', dict(td_sec_counter))
Vset = [p + 4 for p in POS]
P('A1 vtable starts V=p+4 count:', len(Vset), 'unique:', len(set(Vset)))
P('A1 alt variant V=col+4 count:', len(set(dword(p) + 4 for p in POS)),
  'alt symdiff vs p+4:', len(set(dword(p) + 4 for p in POS) ^ set(Vset)))

lawA = {int(k, 16): v for k, v in json.load(open(EXT))['lawA'].items()}
sd = set(Vset) ^ set(lawA)
P('A1 symmetric difference (p+4 vs extent.lawA):', len(sd), sorted(hex(x) for x in sorted(sd))[:10])
# also: do the COL pointers themselves match lawA keys?
colset = set(dword(p) for p in POS)
P('A1 COL address set vs lawA keys symdiff:', len(colset ^ set(lawA)))
R['A1'] = dict(hits=len(POS), uniq=len(set(POS)), vtabs=len(set(Vset)), symdiff_lawA=len(sd),
               td_secs=dict(td_sec_counter), alt_colplus4_symdiff=len(colset ^ set(lawA)))

# 200 random non-hit positions: count classified valid COL (strict + relaxed)
rng0 = random.Random(20261117)
hitset = set(POS)
nonhit = [p for p in range(RD0, RD1 - 3, 4) if p not in hitset]
samp = rng0.sample(nonhit, 200)
P('A1 random 200 non-hit positions: strict-COL-valid =', sum(1 for p in samp if col_parse(p)),
  '| relaxed(COL+0==0 & TD sec ok only) =',
  sum(1 for p in samp if (dword(p) and dword(dword(p)) == 0)))
R['A1']['nonhit200_strict'] = sum(1 for p in samp if col_parse(p))

# ---------- A2 ----------
rdata_only = [p for p in POS if sec_of(dword(dword(p) + 0xC)) == '.rdata']
P('')
P('A2 tables with TD in .rdata only:', len(rdata_only), '| TD in .data:', td_sec_counter.get('.data', 0),
  '| total named:', len(POS))
R['A2'] = dict(td_rdata=len(rdata_only), td_data=td_sec_counter.get('.data', 0))

# ---------- A3 slots ----------
def nslots(V):
    n = 0; a = V
    while True:
        d = dword(a)
        if d is None or not inr(d, '.text'): break
        n += 1; a += 4
    return n
SL = {V: nslots(V) for V in Vset}
tot = sum(SL.values())
mx = max(SL.values()); mxV = [V for V, n in SL.items() if n == mx]
zero = [V for V, n in SL.items() if n == 0]
P('')
P('A3 tables:', len(SL), 'total slots:', tot, 'max slots:', mx, 'at', [hex(x) for x in mxV],
  '| zero-slot tables:', len(zero), [hex(x) for x in zero[:5]])
R['A3'] = dict(tables=len(SL), total_slots=tot, max=mx, max_at=[hex(x) for x in mxV], zero=len(zero))

# ---------- A4 ----------
posl = []
for V, n in SL.items():
    posl.extend(range(V, V + 4 * n, 4))
P('A4 slot dword positions: total', len(posl), 'unique', len(set(posl)))
R['A4'] = dict(total=len(posl), unique=len(set(posl)))

# ---------- A5 ----------
COLADDRS = set(dword(p) for p in POS)
ALLC = collections.Counter()
term_vals = {}
for V, n in SL.items():
    t = V + 4 * n
    v = dword(t)
    term_vals[V] = (t, v)
    ALLC[v] += 1
eq0 = sum(1 for t, v in term_vals.values() if v == 0)
eqcol = sum(1 for t, v in term_vals.values() if v in COLADDRS)
secv = collections.Counter(sec_of(v) if v is not None else None for t, v in term_vals.values())
P('')
P('A5 terminator value==0:', eq0, '| ==some COL addr:', eqcol,
  '| distinct values:', len(ALLC), '| value-section:', dict(secv))
# terminator position section
secp = collections.Counter(sec_of(t) for t, v in term_vals.values())
P('A5 terminator POSITION section:', dict(secp))
R['A5'] = dict(eq0=eq0, eqcol=eqcol, distinct=len(ALLC),
               val_sec={str(k): v for k, v in secv.items()},
               pos_sec={str(k): v for k, v in secp.items()})

# ---------- A6 ----------
def nextpos(t):
    i = bisect.bisect_left(POS, t)
    return POS[i] if i < len(POS) else None
d0 = 0; dists = collections.Counter()
for V, n in SL.items():
    t = V + 4 * n
    np_ = nextpos(t)
    if np_ is None: continue
    dd = np_ - t
    dists[dd] += 1
    if dd == 0: d0 += 1
P('')
P('A6 distance(termpos, next COL-ptr pos)==0:', d0, '| dist histogram top:', dists.most_common(6))
dP = 0
for V, n in SL.items():
    t = V + 4 * (n + 1)
    np_ = nextpos(t)
    if np_ is not None and np_ == t: dP += 1
P('A6 with slots+1: count of termpos2 landing exactly on a COL-ptr position:', dP)
R['A6'] = dict(dist0=d0, plus1=dP, dist_hist=dict(dists.most_common(10)))

# ---------- A7 ----------
byname = collections.defaultdict(list)
for p in POS: byname[INFO[p][2]].append(p + 4)
multi = {k: v for k, v in byname.items() if len(v) >= 2}
P('')
P('A7 named tables:', len(POS), '| distinct names:', len(byname),
  '| names with >=2 tables:', len(multi), '| tables in those groups:', sum(len(v) for v in multi.values()))
P('A7 group size histogram:', dict(collections.Counter(len(v) for v in multi.values())))
R['A7'] = dict(named=len(POS), distinct=len(byname), multi=len(multi),
               multi_tables=sum(len(v) for v in multi.values()),
               size_hist={str(k): v for k, v in collections.Counter(len(v) for v in multi.values()).items()})

# ---------- A8 voff ----------
VOFF = {}
for p in POS:
    col = INFO[p][0]
    VOFF[p + 4] = dword(col + 4)
vals = collections.Counter(VOFF.values())
P('')
P('A8 all voff %4==0:', all(v % 4 == 0 for v in VOFF.values()),
  '| voff==0 tables:', vals.get(0, 0),
  '| distinct voff values:', len(vals), '| 21784 count:', vals.get(21784, 0))
sv = sorted(vals.items())
P('A8 voff full set (value:count):', sv if len(sv) <= 400 else str(len(sv)) + ' entries (truncated)')
# cross-check: is voff==0 exactly one per distinct name?
onezero = sum(1 for n, vs in byname.items() if sum(1 for V in vs if VOFF[V] == 0) == 1)
P('A8 names with exactly one voff==0 table:', onezero, '/', len(byname))
R['A8'] = dict(all_mult4=all(v % 4 == 0 for v in VOFF.values()), zero=vals.get(0, 0),
               distinct=len(vals), c21784=vals.get(21784, 0), voffs=sv, names_one_zero=onezero)

# ---------- A9 ----------
pw_ok = 0; desc_ok = 0; last0_ok = 0; last0_bad = []
for n, vs in multi.items():
    vs2 = sorted(vs)
    vv = [VOFF[V] for V in vs2]
    if len(set(vv)) == len(vv): pw_ok += 1
    if all(vv[i] > vv[i + 1] for i in range(len(vv) - 1)): desc_ok += 1
    if VOFF[vs2[-1]] == 0: last0_ok += 1
    else: last0_bad.append((n, hex(vs2[-1]), VOFF[vs2[-1]]))
P('')
P('A9 groups:', len(multi), '| pairwise-distinct voff:', pw_ok, '| strictly descending by addr:', desc_ok,
  '| last-by-addr voff==0:', last0_ok, '| last!=0:', last0_bad[:6])
R['A9'] = dict(groups=len(multi), pairwise=pw_ok, desc=desc_ok, last0=last0_ok, last0_bad=last0_bad[:10])

# ---------- A10 stores ----------
text = bytes(img[T0 - IB:T1 - IB])
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
try:
    md.skipdata = True
except Exception as e:
    P('skipdata set failed', e)
MEMRE = re.compile(r'^dword ptr \[([a-z0-9]+)((?: [+-] 0x[0-9a-f]+)|(?: [+-] \d+))?\], (0x[0-9a-f]+)$')
OKBASE = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi'}
Vmap = set(SL)
cands = []
CH = 64 * 1024
start = 0; desync = 0; ninsn = 0
while start < len(text):
    buf = text[start:start + CH + 16]
    last = start
    for (a, sz, mn, ops) in md.disasm_lite(buf, T0 + start):
        o = a - T0
        if o >= start + CH: break
        last = o + sz; ninsn += 1
        if mn != 'mov': continue
        m = MEMRE.match(ops)
        if not m: continue
        base = m.group(1)
        if base not in OKBASE: continue
        imm = int(m.group(3), 16)
        if imm not in Vmap: continue
        disp = 0
        if m.group(2):
            s2 = m.group(2).strip()
            disp = int(s2[2:], 16) if s2[:2] in ('+ ', '- ') and s2[2] == '0' else int(s2[1:], 0)
            if s2.startswith('-'): disp = -disp
        cands.append((a, sz, base, disp, imm))
    if last <= start:
        desync += 1; start += 1
    else:
        start = last
P('')
P('A10 linear sweep instructions:', ninsn, '| desync resyncs:', desync, '| regex candidates:', len(cands))

# B1: certify each candidate by re-decoding exact bytes with detail
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
stores = []
rej = collections.Counter()
for (a, sz, base_c, disp_c, imm_c) in cands:
    code = bytes(img[a - IB:a - IB + 16])
    g = list(md2.disasm(code, a, count=1))
    if len(g) != 1: rej['nodecode'] += 1; continue
    i = g[0]
    if i.id != X86_INS_MOV: rej['not_mov'] += 1; continue
    if len(i.operands) != 2: rej['nops'] += 1; continue
    o0, o1 = i.operands
    if o0.type != X86_OP_MEM or o1.type != X86_OP_IMM: rej['optype'] += 1; continue
    if o0.mem.base not in (X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX, X86_REG_ESI, X86_REG_EDI):
        rej['base'] += 1; continue
    if o0.mem.index != 0: rej['index'] += 1; continue
    if o1.imm != imm_c: rej['imm'] += 1; continue
    if o0.mem.disp != disp_c: rej['disp'] += 1; continue
    if i.size != sz: rej['size'] += 1; continue
    stores.append((a, imm_c, o0.mem.disp, o0.mem.base, i.size))
P('A10 certified stores:', len(stores), '| rejects:', dict(rej))
cov = set(s[1] for s in stores)
voff_hit = sum(1 for s in stores if s[2] == VOFF.get(s[1]))
voffp4 = sum(1 for s in stores if s[2] == VOFF.get(s[1], 0) + 4)
disp0 = sum(1 for s in stores if s[2] == 0)
P('A10 covers tables:', len(cov), '/', len(SL), '| disp==voff:', voff_hit,
  '=%.2f%%' % (100.0 * voff_hit / len(stores)), '| disp==voff+4:', voffp4,
  '| disp==0:', disp0)
# shuffle control
vl = [VOFF[V] for V in sorted(SL)]
rng = random.Random(424242)
fr = []
for _ in range(1000):
    perm = vl[:]; rng.shuffle(perm)
    mp = dict(zip(sorted(SL), perm))
    fr.append(sum(1 for s in stores if s[2] == mp[s[1]]) / len(stores))
P('A10 voff-shuffle x1000: mean=%.4f min=%.4f max=%.4f' % (sum(fr) / len(fr), min(fr), max(fr)))
# byte-coincidence baseline for B1: how many raw 4-byte occurrences of each vtable VA in .text
vbytes = {V: struct.pack('<I', V) for V in Vmap}
occ_total = 0
for V, b in vbytes.items():
    i = text.find(b)
    while i >= 0:
        occ_total += 1
        i = text.find(b, i + 1)
P('A10 byte-level occurrences of vtable VA as 4-byte pattern in .text:', occ_total,
  '(certified stores:', len(stores), ')')
R['A10'] = dict(stores=len(stores), covers=len(cov), voff_hit=voff_hit,
                pct=100.0 * voff_hit / len(stores), voffp4=voffp4, disp0=disp0,
                shuffle_mean=sum(fr) / len(fr), byte_occ=occ_total, rejects=dict(rej))

json.dump(R, open(OUTJ, 'w'), indent=1)
P('')
P('JSON ->', OUTJ)
# emit sample store addresses for objdump cross-check
import os
samp3 = [s for s in stores[:3]]
json.dump([(hex(s[0]), hex(s[1]), s[2], s[4]) for s in samp3], open(OUTJ + '.samples', 'w'))
for k, s in enumerate(samp3):
    a = s[0]
    with open('/home/t628/projects/ra2-campaign-forge/_r254_r17/a1/samp%d.bin' % k, 'wb') as f:
        f.write(bytes(img[a - IB - 12:a - IB + 12]))
P('samples', [(hex(s[0]), hex(s[1]), s[2]) for s in samp3])
