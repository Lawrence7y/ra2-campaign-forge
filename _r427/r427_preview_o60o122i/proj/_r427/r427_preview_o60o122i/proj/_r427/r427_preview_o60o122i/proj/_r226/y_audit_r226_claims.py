#!/usr/bin/env python3
# R226-AUDIT read-only cross-check v3 (family=deepseek, role=audit). Writes only _r226/y_audit_*.
import hashlib, struct, sys

BASE = '/home/t628/projects/ra2-campaign-forge/'
PATH = BASE + 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TEXT_VA, TEXT_OFF, TEXT_RAW = 0x401000, 0x1000, 0x3e0000
CH = 0x10000

lines = []
def P(s=''):
    lines.append(s); print(s)

data = open(PATH, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
P('sha256 ' + sha)
if sha != EXP:
    P('SHA MISMATCH -> STOP'); sys.exit(1)

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
pe = pefile.PE(PATH, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b'\x00').decode('latin1'), IB + s.VirtualAddress, s.PointerToRawData,
         s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections]
def va2off(va):
    for n, b, p, v, r in secs:
        if b <= va < b + max(v, r):
            o = p + (va - b); return o if o < len(data) else None
    return None
def rd(va, n):
    o = va2off(va); return data[o:o + n] if o is not None else b''
P('SECTIONS ' + ' | '.join('%s va=%s off=%s rsz=%s' % (n, hex(b), hex(p), hex(r)) for n, b, p, v, r in secs))

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False

def seq(va, n, first_ret=False):
    buf = rd(va, n); res = []
    for a, sz, mn, ops in md.disasm_lite(buf, va):
        o = a - va; res.append((a, sz, mn, ops.replace(' ', ''), bytes(buf[o:o + sz])))
        if first_ret and mn.startswith('ret'): break
    return res

def linear(lo, hi):
    res = []; drift = 0; pos = lo; buf = rd(lo, (hi - lo) + 16)
    while pos < hi:
        nxt = None; maxend = None
        for a, sz, mn, ops in md.disasm_lite(buf, pos):
            if a >= hi: nxt = a; break
            o = a - lo; res.append((a, sz, mn, ops.replace(' ', ''), bytes(buf[o:o + sz]))); maxend = a + sz
        if nxt is not None: pos = nxt
        elif maxend is None: drift += 1; pos += 1
        elif maxend < hi: drift += 1; pos = maxend + 1
        else: pos = hi
    return res, drift, set(x[0] for x in res)

def relt(a, sz, bs):
    if sz == 5 and bs[0] in (0xe8, 0xe9): return a + 5 + struct.unpack('<i', bs[1:5])[0]
    if sz == 6 and bs[0] == 0x0f and 0x80 <= bs[1] <= 0x8f: return a + 6 + struct.unpack('<i', bs[2:6])[0]
    if sz == 2 and (bs[0] == 0xeb or 0x70 <= bs[0] <= 0x7f or 0xe0 <= bs[0] <= 0xe3):
        return a + 2 + struct.unpack('<b', bs[1:2])[0]
    return None

def boundaries(lo, hi):
    """MSVC x86 layout rule: [ret|int3] + >=1 nop  =>  next non-nop byte starts a new function."""
    ev, drift, starts = linear(lo, hi)
    ents = []
    for i, x in enumerate(ev):
        if x[2].startswith('ret') or x[2] == 'int3':
            j = i + 1; k = 0
            while j < len(ev) and ev[j][2] == 'nop': k += 1; j += 1
            if k >= 1 and j < len(ev) and ev[j][0] <= hi:
                ents.append((ev[j][0], x[0], k))
    return [e[0] for e in ents], ents, ev, starts, drift

H32, H8 = [], []
def byte_scan():
    lim = TEXT_OFF + TEXT_RAW
    for op in (0xe8, 0xe9):
        i = TEXT_OFF
        while True:
            i = data.find(bytes([op]), i, lim)
            if i < 0: break
            va = TEXT_VA + (i - TEXT_OFF)
            H32.append((va, va + 5 + struct.unpack('<i', data[i + 1:i + 5])[0], op)); i += 1
    i = TEXT_OFF
    while True:
        i = data.find(b'\x0f', i, lim)
        if i < 0: break
        if 0x80 <= data[i + 1] <= 0x8f:
            va = TEXT_VA + (i - TEXT_OFF)
            H32.append((va, va + 6 + struct.unpack('<i', data[i + 2:i + 6])[0], data[i + 1]))
        i += 1
    for op in [0xeb] + list(range(0xe0, 0xe4)) + list(range(0x70, 0x80)):
        i = TEXT_OFF
        while True:
            i = data.find(bytes([op]), i, lim)
            if i < 0: break
            va = TEXT_VA + (i - TEXT_OFF)
            H8.append((va, va + 2 + struct.unpack('<b', data[i + 1:i + 2])[0], op)); i += 1
byte_scan()
def b32(t): return sorted((s, op) for s, tg, op in H32 if tg == t)
def b8(t):  return sorted((s, op) for s, tg, op in H8 if tg == t)

WINS = [(0x7c2480, 0x7c2d10), (0x7c3700, 0x7c3820), (0x7be5c0, 0x7be660),
        (0x7be900, 0x7be970), (0x7c3e00, 0x7c3ec0), (0x7bf0d0, 0x7bf190), (0x7598c0, 0x759e80)]
TGTS = (0x7c2d00, 0x7c3750, 0x7c2cfa, 0x7c3746, 0x7be940, 0x7c3eb0)
def sweep():
    hits = []; n = 0; drift = 0; pos = 0
    while pos < TEXT_RAW:
        lim = min(pos + CH, TEXT_RAW)
        buf = data[TEXT_OFF + pos: TEXT_OFF + min(lim + 16, TEXT_RAW)]
        nxt = None; maxend = None
        for a, sz, mn, ops in md.disasm_lite(buf, TEXT_VA + pos):
            st = a - TEXT_VA
            if st >= lim: nxt = st; break
            n += 1; maxend = st + sz
            o = a - (TEXT_VA + pos); bs = bytes(buf[o:o + sz])
            t = relt(a, sz, bs)
            if t in TGTS: hits.append((a, sz, mn, t))
        if nxt is not None: pos = nxt
        elif maxend is None: drift += 1; pos += 1
        elif maxend < TEXT_RAW: drift += 1; pos = maxend + 1
        else: pos = TEXT_RAW
    return hits, n, drift
HITS, NINS, SDRIFT = sweep()
def al(t, kinds=None):
    return sorted(s for s, sz, mn, tg in HITS if tg == t and (kinds is None or mn in kinds))

V = {}
def judge(k, v, d):
    V[k] = v; P('%s %s | %s' % (k, v, d))

# ================= A =================
P(''); P('## A 入口与边界')
b1 = rd(0x7c2cf9, 7); f1 = seq(0x7c2d00, 8)[:1]
judge('A1', 'PASS' if (b1[:1] == b'\xc3' and b1[1:] == b'\x90' * 6 and f1 and f1[0][4] == b'\x51') else 'FAIL',
      '0x7c2cf9=%s | 0x7c2cfa..ff=%s (nop=%d) | 0x7c2d00 first insn=%s %s bytes=%s'
      % (b1[:1].hex(), b1[1:].hex(), b1[1:].count(0x90), f1[0][2] if f1 else '?', f1[0][3] if f1 else '?', f1[0][4].hex() if f1 else '?'))
s2 = seq(0x7c2d00, 0x800, True); r2 = s2[-1]; ln2 = r2[0] + r2[1] - 0x7c2d00
ent2, _, ev2, st2, d2 = boundaries(0x7c2d00, 0x7c3200)
judge('A2', 'PASS' if (r2[0] == 0x7c30bf and ln2 == 962) else 'FAIL',
      'first ret %s (%s,%d B) insns=%d | body 0x7c2d00..%s len=%d B | next padding-boundary entry=%s | decode drift=%d'
      % (hex(r2[0]), r2[2], r2[1], len(s2), hex(r2[0] + r2[1] - 1), ln2, hex(ent2[0]) if ent2 else '?', d2))
b3 = rd(0x7c3740, 6); n3 = rd(0x7c3746, 10); s3 = seq(0x7c3750, 0x200, True); r3 = s3[-1]
v3 = struct.unpack('<I', b3[1:5])[0] if b3[0] == 0xb8 else None; ln3 = r3[0] + r3[1] - 0x7c3750
judge('A3', 'PASS' if (b3[0] == 0xb8 and v3 == 0x84e7c4 and n3 == b'\x90' * 10 and rd(0x7c3750, 1) == b'\x56' and r3[0] == 0x7c37f0 and ln3 == 161) else 'FAIL',
      '0x7c3740 mov eax,0x%x; ret@0x7c3745 | 0x7c3746..f nops=%d | 0x7c3750=%s -> first ret %s | len=%d B'
      % (v3 or 0, n3.count(0x90), s3[0][2], hex(r3[0]), ln3))
p4 = rd(0x7c2584, 12); f4 = seq(0x7c2590, 8)[:1]
judge('A4', 'PASS' if (p4[0] == 0xc3 and p4[1:] == b'\x90' * 11 and f4 and f4[0][4] in (b'\x83\xec\x10', b'\x81\xec\x10\x00\x00\x00')) else 'FAIL',
      '0x7c2584=%s+nops=%d | 0x7c2590 first insn=%s %s bytes=%s' % (p4[:1].hex(), p4[1:].count(0x90),
      f4[0][2] if f4 else '?', f4[0][3] if f4 else '?', f4[0][4].hex() if f4 else '?'))

# ================= B =================
P(''); P('## B 到达性')
cB1 = [0x759ac8, 0x759b47, 0x759d2a, 0x759dde, 0x759e34]; cB2 = [0x7c2f32, 0x7c302b]
a1 = al(0x7c2d00, ('call', 'jmp')); a1any = al(0x7c2d00)
e1, E1P, ev1, st1, d1 = boundaries(0x759900, 0x759e80)
l1c = sorted(x[0] for x in ev1 if relt(x[0], x[1], x[4]) == 0x7c2d00)
judge('B1', 'PASS' if (a1 == cB1 and a1any == cB1 and l1c == cB1) else 'FAIL',
      'aligned sweep call/jmp=%d %s (all-mn=%d) | local linear 0x759900..0x759e80 drift=%d calls->0x7c2d00=%d %s'
      % (len(a1), [hex(x) for x in a1], len(a1any), d1, len(l1c), [hex(x) for x in l1c]))
a2 = al(0x7c3750, ('call', 'jmp')); a2any = al(0x7c3750)
l2c = sorted(x[0] for x in ev2 if relt(x[0], x[1], x[4]) == 0x7c3750)
judge('B2', 'PASS' if (a2 == cB2 and a2any == cB2 and l2c == cB2) else 'FAIL',
      'aligned sweep=%d %s (all-mn=%d) | local linear inside 0x7c2d00 function (drift=%d) calls=%d %s'
      % (len(a2), [hex(x) for x in a2], len(a2any), d2, len(l2c), [hex(x) for x in l2c]))
p1 = b32(0x7c2d00); p2 = b32(0x7c3750)
judge('B3', 'PASS' if ([s for s, _ in p1] == cB1 and [s for s, _ in p2] == cB2) else 'FAIL',
      'pure-byte rel32(full .text): 0x7c2d00=%d %s | 0x7c3750=%d %s'
      % (len(p1), [hex(s) for s, _ in p1], len(p2), [hex(s) for s, _ in p2]))
n4 = [(len(b32(0x7c2cfa)), len(b8(0x7c2cfa)), len(al(0x7c2cfa))), (len(b32(0x7c3746)), len(b8(0x7c3746)), len(al(0x7c3746)))]
judge('B4', 'PASS' if all(sum(t) == 0 for t in n4) else 'FAIL',
      '0x7c2cfa b32=%d b8=%d aligned=%d | 0x7c3746 b32=%d b8=%d aligned=%d' % (n4[0] + n4[1]))

# ================= C =================
P(''); P('## C this 指针与调用者')
PAT = b'\x8b\x8e\x00\x02\x00\x00'; pos_of = {x[0]: i for i, x in enumerate(ev1)}
c1 = []
for s in cB1:
    i = pos_of[s]; prev = ev1[i - 1]
    pre3 = [(hex(x[0]), x[3]) for x in ev1[max(0, i - 3):i]]
    c1.append((s, rd(s - 14, 14).find(PAT), pre3, prev[3], prev[0] + prev[1] == s, st1 and PAT in rd(s - 14, 14)))
ok = all(x[1] >= 0 and x[4] for x in c1) and all(0x759abc <= s - 14 + x[1] for s, x in [(x[0], x) for x in c1])
judge('C1', 'PASS' if ok else 'PARTIAL' if all(x[1] >= 0 for x in c1) else 'FAIL',
      'site[win14_idx, prev3, prev_insn, adjacent, pat_present]: ' + ' '.join(
      '%s:%d:%s:%s:%s:%s' % (hex(s), ix, p3, pv, ad, pp) for s, ix, p3, pv, ad, pp in c1))
# pattern occurrences must themselves be instruction starts of `mov ecx,[esi+0x200]`
patat = [(hex(s - 14 + ix)) for s, ix, _, _, _, _ in c1]
patst = [(hex(a), ops) for a, sz, mn, ops, bs in ev1 if bs == PAT]
P('   PAT as instruction starts: %s' % patst)

cand = sorted(x for x in (e1 + [0x759900]) if 0x759900 <= x < 0x759e80)
boundmap = {}
for i, e in enumerate(cand):
    boundmap[e] = cand[i + 1] if i + 1 < len(cand) else 0x759e80
def fun(s):
    got = [e for e in cand if e <= s]
    return got[-1] if got else None
by = {}
for s in cB1: by.setdefault(fun(s), []).append(s)
claim = {0x759940: [0x759ac8, 0x759b47], 0x759c30: [0x759d2a, 0x759dde], 0x759e10: [0x759e34]}
alt = [x for x in (0x759bb2, 0x759bc0, 0x759d87, 0x759da5, 0x759db4)]
judge('C2', 'PASS' if (by == claim) else 'FAIL',
      'padding-boundary entries in region=%s | site->entry=%s | candidates NOT entries (no ret+nop boundary)=%s'
      % ([hex(x) for x in cand], {hex(k): [hex(v) for v in vs] for k, vs in sorted(by.items())},
         [hex(x) for x in alt if x not in cand]))
for x in alt:
    pre = rd(x - 2, 2); j = x - 1; k = 0
    while j > 0x759900 and rd(j, 1) == b'\x90': k += 1; j -= 1
    refs = [(hex(s), hex(op)) for s, tg, op in H32 if tg == x] + [(hex(s), hex(op)) for s, tg, op in H8 if tg == x]
    P('   %s is_entry=%s pad_before=%d xrefs=%s' % (hex(x), x in cand, k, refs))
P('   boundaries(entry<-ret,+nop): ' + ' '.join('%s<-%s(+%d)' % (hex(e), hex(r), k) for e, r, k in E1P))

# ================= D =================
P(''); P('## D 对象与工厂')
FN_LO = 0x7c2590
be, be_pairs, evd, std_, dd = boundaries(FN_LO, 0x7c2d00)
FN_HI = be[0] if be else 0x7c2d00
P('   factory body derived: 0x7c2590..%s (next padding-boundary entry=%s) drift=%d insns=%d rets=%d'
  % (hex(FN_HI - 1), hex(FN_HI), dd, len(evd), len([x for x in evd if x[2].startswith('ret')])))
P('   boundaries inside window: ' + ' '.join('%s<-%s(+%d)' % (hex(e), hex(r), k) for e, r, k in be_pairs))
body = [x for x in evd if x[0] < FN_HI]
cD1 = [0x7c25e9, 0x7c260a, 0x7c2629, 0x7c2685]
pw = [x[0] for x in body if x[4][:5] == b'\x68\xdc\x07\x00\x00']
wide = [x[0] for x in evd if x[4][:5] == b'\x68\xdc\x07\x00\x00']
judge('D1', 'PASS' if (pw == cD1 and wide == cD1 + [0x7c2ce0]) else 'PARTIAL' if set(pw) & set(cD1) else 'FAIL',
      'insn-start push imm32=0x7dc inside factory body(0x7c2590..%s)=%d %s | within window 0x7c2590..0x7c2cf9=%d adds 0x7c2ce0 which lies in separate function starting %s'
      % (hex(FN_HI - 1), len(pw), [hex(a) for a in pw], len(wide), hex(be[0]) if be else '?'))
m2 = rd(0x7c2635, 5) == b'\xb9\xf7\x01\x00\x00'; r2c = rd(0x7c2641, 2) == b'\xf3\xab'
judge('D2', 'PASS' if (m2 and r2c and 0x1f7 * 4 == 0x7dc and 0x7c2641 in std_ and 0x7c2635 in std_) else 'FAIL',
      '0x7c2635=%s mov_ecx_0x1f7=%s | 0x7c2641=%s rep_stosd=%s insn-start=%s | 0x1f7*4=0x%x == 0x7dc'
      % (rd(0x7c2635, 5).hex(), m2, rd(0x7c2641, 2).hex(), r2c, 0x7c2641 in std_, 0x1f7 * 4))
c3 = [(x[0], x[2]) for x in body if relt(x[0], x[1], x[4]) == 0x7be670]
judge('D3', 'PASS' if c3 == [(0x7c2bff, 'call')] else 'FAIL',
      'call 0x7be670 in body=%d %s | byte-rel32 sites anywhere in body=%d'
      % (len(c3), [(hex(a), m) for a, m in c3], len([s for s, _ in b32(0x7be670) if FN_LO <= s < FN_HI])))
i4 = [x for x in body if x[0] == 0x7c2c4d]
judge('D4', 'PASS' if (rd(0x7c2c4d, 2) == b'\x89\x19' and i4) else 'FAIL',
      '0x7c2c4d=%s = %s %s | insn-start=%s in-body=%s | tail: %s'
      % (rd(0x7c2c4d, 2).hex(), i4[0][2] if i4 else '?', i4[0][3] if i4 else '?', 0x7c2c4d in std_, 0x7c2c4d < FN_HI,
         [hex(x[0]) + ':' + x[3] for x in body if 0x7c2c40 <= x[0] <= 0x7c2c54]))
d5, dd5, _ = linear(0x7be5d0, 0x7be660); tab = struct.unpack('<5I', rd(0x7be620, 20))
jm = [x[0] for x in d5 if x[2] == 'jmp' and x[3].startswith('dwordptr[eax*4+0x7be620]')]
ct = (0x7be5e6, 0x7be5f7, 0x7be608, 0x7be608, 0x7be610); intxt = all(TEXT_VA <= v < TEXT_VA + TEXT_RAW for v in tab)
judge('D5', 'PASS' if (jm == [0x7be5df] and tab == ct and intxt) else 'PARTIAL' if tab == ct else 'FAIL',
      '0x7be5d0 prologue=%s | jmp[eax*4+0x7be620] at %s | table@0x7be620=%s all-in-.text=%s | drift=%d'
      % ([(hex(x[0]), x[3]) for x in d5[:6]], [hex(a) for a in jm], [hex(v) for v in tab], intxt, dd5))

# ================= E =================
P(''); P('## E 反控')
e_1 = b32(0x7be940); e1a = al(0x7be940)
judge('E1', 'PASS' if ([s for s, _ in e_1] == [0x7bf112, 0x7bf15f]) else 'FAIL',
      'pure-byte rel32=%d %s | aligned=%d %s' % (len(e_1), [hex(s) for s, _ in e_1], len(e1a), [hex(x) for x in e1a]))
e32 = b32(0x7c3eb0); e8 = b8(0x7c3eb0); ea = al(0x7c3eb0)
cov, src = [], 'none'
for lo in (0x7c3e40, 0x7c3d80, 0x7c3e89, 0x7c3e00):
    c, _, _st = linear(lo, 0x7c3ec0)
    hit = [x for x in c if x[0] <= 0x7c3e8a < x[0] + x[1]]
    if hit: cov, src = hit, 'linear-' + hex(lo); break
judge('E2', 'PASS' if (len(e32) == 0 and [s for s, _ in e8] == [0x7c3e8a] and cov and cov[0][0] != 0x7c3e8a) else 'FAIL',
      'rel32->0x7c3eb0=%d | rel8=%d %s | aligned=%d | bytes@0x7c3e89=%s | inside %s %s @%s size=%d (%s)'
      % (len(e32), len(e8), [(hex(s), hex(o)) for s, o in e8], len(ea), rd(0x7c3e89, 5).hex(),
         cov[0][2] if cov else '?', cov[0][3] if cov else '?', hex(cov[0][0]) if cov else '?', cov[0][1] if cov else 0, src))

P('')
P('RUN python3 _r226/y_audit_r226_claims.py  self-check sha256sum ra2bench/gamemd.exe = ' + sha)
P('SUMMARY PASS=%d PARTIAL=%d FAIL=%d' % (sum(1 for v in V.values() if v == 'PASS'),
                                          sum(1 for v in V.values() if v == 'PARTIAL'),
                                          sum(1 for v in V.values() if v == 'FAIL')))
open(BASE + '_r226/y_audit_r226_result.txt', 'w').write('\n'.join(lines) + '\n')
