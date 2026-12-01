# -*- coding: utf-8 -*-
"""R276 lead recompute: COL+4 semantics.
(A) COL+4 census vs RTTI CHD mdisp set (own CHD), with controls.
(B) install-site displacement law restricted to secondary COLs (COL+4 != 0).
Streaming disasm_lite over .text in 64KB chunks; detail only for hit windows.
"""
import sys, struct, collections, re
sys.path.insert(0, '_r275')
from common import B, sec_of, dw, raw_span, TIVFT
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

name_re = re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')

def tdname(td):
    n, o = sec_of(td)
    if o is None or o + 0xd0 > len(B):
        return None
    if struct.unpack_from('<I', B, o)[0] != TIVFT:
        return None
    if not name_re.match(B[o + 8:o + 8 + 200]):
        return None
    return B[o + 8:B.find(b'\0', o + 8)].decode('ascii')

def core(n):
    if n is None:
        return None
    n = n[4:] if n[:4] in ('.?AV', '.?AU') else n
    return n[:-2] if n.endswith('@@') else n

COLS = {}
VTS = {}
for sn in ('.rdata', '.data'):
    base, span = raw_span(sn)
    for c in range(base, base + span - 0x1c, 4):
        if dw(c) != 0:
            continue
        n = tdname(dw(c + 0xc))
        if n:
            COLS[c] = n
    for va in range(base, base + span - 4, 4):
        v0 = dw(va)
        if v0 is None or sec_of(v0)[0] != '.text':
            continue
        if dw(va - 4) in COLS:
            VTS[va] = dw(va - 4)

OUT = []
OUT.append('M0 COL candidates=%d vtable=%d distinct COL referenced=%d'
           % (len(COLS), len(VTS), len(set(VTS.values()))))

def bcd_list(chd):
    k = dw(chd + 8); arr = dw(chd + 0xc)
    if k is None or arr is None:
        return []
    res = []
    for j in range(k):
        b = dw(arr + 4 * j)
        if b is None:
            break
        res.append(b)
    return res

# ---- (A) COL+4 vs own CHD mdisp set ----
ins = 0; nots = 0; amb = 0; zero_primary = 0
chd_nozero = 0
owner = collections.Counter()
chds = set()
bcd_total = 0; nz_m = 0; nz_v = 0; pdisp_neg = 0; pdisp_other = 0
for c in sorted(COLS):
    chd = dw(c + 0x10)
    if chd is None:
        continue
    O = dw(c + 4)
    ms = []
    for b in bcd_list(chd):
        m = dw(b + 8); p = dw(b + 0xc); v = dw(b + 0x10)
        bcd_total += 1
        if m not in (0, None):
            nz_m += 1
        if v not in (0, None):
            nz_v += 1
        if p == 0xffffffff:
            pdisp_neg += 1
        elif p is not None:
            pdisp_other += 1
        if m is not None:
            ms.append((m, dw(b)))
    if chd not in chds:
        chds.add(chd)
        if 0 not in [m for m, _ in ms]:
            chd_nozero += 1
    if O in [m for m, _ in ms]:
        ins += 1
        if [m for m, _ in ms].count(O) > 1:
            amb += 1
        if O != 0:
            hitn = None
            for m, t in ms:
                if m == O:
                    hitn = core(tdname(t)); break
            owner[hitn] += 1
    else:
        nots += 1
    if O == 0:
        zero_primary += 1

OUT.append('A1 COL+4 in own CHD mdisp set = %d / %d (not in: %d, ambiguous>1: %d)'
           % (ins, ins + nots, nots, amb))
OUT.append('A2 COL+4 == 0 (primary views) = %d ; nonzero = %d' % (zero_primary, ins + nots - zero_primary))
OUT.append('A3 CHDs=%d ; CHDs without an offset-0 subobject = %d' % (len(chds), chd_nozero))
OUT.append('A4 BCD entries=%d mdisp!=0=%d vdisp!=0=%d pdisp==0xffffffff=%d pdisp other=%d'
           % (bcd_total, nz_m, nz_v, pdisp_neg, pdisp_other))
OUT.append('A5 secondary COL offset owner-interface histogram: %s' % (owner.most_common(10),))

# controls
ctrl_shift = ctrl_rand = 0; nz_tot = 0
cols = sorted(COLS)
import random
random.seed(7)
for c in cols:
    chd = dw(c + 0x10)
    if chd is None:
        continue
    ms = set(m for m, _ in
             [(dw(b + 8), dw(b)) for b in bcd_list(chd)] if m is not None)
    if dw(c + 4) == 0:
        continue
    nz_tot += 1
    if dw(c + 4) + 4 in ms:
        ctrl_shift += 1
    rc = cols[random.randrange(len(cols))]
    rchd = dw(rc + 0x10)
    rms = set(dw(b + 8) for b in bcd_list(rchd))
    if dw(c + 4) in rms:
        ctrl_rand += 1
OUT.append('A6 CONTROL over the %d nonzero-O COLs: O+4 hits=%d ; O against random other CHD mdisp set hits=%d'
           % (nz_tot, ctrl_shift, ctrl_rand))

# ---- (B) install-site law on secondary COLs ----
code = B[0x1000:0x1000 + 0x3df38d]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
ins_list = []
for off in range(0, len(code), 64 * 1024):
    for t in md.disasm_lite(code[off:off + 64 * 1024], 0x401000 + off):
        ins_list.append(t)
OUT.append('B0 linear instructions=%d' % len(ins_list))

imms = {'0x%x' % v: v for v in VTS}
PAT = re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores = []
for i, (a, sz, mn, op) in enumerate(ins_list):
    if mn != 'mov' or ', ' not in op:
        continue
    pp = op.split(', ')
    if len(pp) != 2:
        continue
    v = imms.get(pp[1])
    if v is None:
        continue
    m = PAT.match(pp[0])
    if not m:
        continue
    stores.append((i, a, m.group(1), int(m.group(2), 16) if m.group(2) else 0, v))
OUT.append('B1 mov-imm VT stores=%d distinct VT=%d' % (len(stores), len(set(s[4] for s in stores))))

def trace(i, reg):
    bias = 0; cur = reg; hops = 0
    for k in range(1, 13):
        j = i - k
        if j < 0:
            return None
        a2, s2, m2, o2 = ins_list[j]
        if not o2.startswith(cur):
            continue
        mm = re.match(r'^(?:[a-z]+ )?([a-z0-9]+), ([a-z0-9]+)$', o2)
        if m2 == 'mov' and mm and mm.group(1) == cur and mm.group(2) in (
                'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp'):
            cur = mm.group(2); hops += 1; continue
        if m2 == 'lea' and o2.startswith(cur + ', '):
            src = o2.split(', ')[1]
            mm2 = re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$', src)
            if mm2:
                bias += (int(mm2.group(2), 16) if mm2.group(2) else 0)
                if mm2.group(1) == cur:
                    return (cur, bias)
                cur = mm2.group(1); hops += 1; continue
            return (cur, bias)
        if m2 in ('add', 'sub') and o2.startswith(cur + ', '):
            try:
                imm = int(o2.split(', ')[1], 16)
            except ValueError:
                return None
            bias += imm if m2 == 'add' else -imm
            continue
        if m2 == 'mov' and o2.startswith(cur + ','):
            return (cur, bias)
    return (cur, bias) if hops or bias else None

sec_ok = sec_bad = 0
sec_esp = 0
badlist = []
for (i, a, reg, disp, v) in stores:
    col = VTS[v]
    O = dw(col + 4)
    if O == 0:
        continue
    if reg == 'esp':
        sec_esp += 1
        continue
    t = trace(i, reg)
    bias = 0 if t is None else t[1]
    eff = disp + bias
    if eff == O:
        sec_ok += 1
    else:
        sec_bad += 1
        if len(badlist) < 25:
            badlist.append((hex(a), reg, disp, bias, eff, O, core(COLS[col])))
OUT.append('B2 secondary-COL stores (COL+4 != 0, non-esp) exact eff==COL+4 : %d ok / %d bad'
           % (sec_ok, sec_bad))
OUT.append('B3 secondary-COL stores skipped (esp base) = %d' % sec_esp)
OUT.append('B4 bad samples: %s' % (badlist,))

# same test for primary COLs (COL+4 == 0): expect store at disp 0 or after no bias
pri_ok = pri_bad = 0; pri_esp = 0
for (i, a, reg, disp, v) in stores:
    col = VTS[v]
    if dw(col + 4) != 0:
        continue
    if reg == 'esp':
        pri_esp += 1
        continue
    t = trace(i, reg)
    bias = 0 if t is None else t[1]
    if disp + bias == 0:
        pri_ok += 1
    else:
        pri_bad += 1
OUT.append('B5 primary-COL stores (COL+4 == 0) eff==0 : %d ok / %d bad ; esp base skipped %d'
           % (pri_ok, pri_bad, pri_esp))
OUT.append('B6 CONTROL: secondary stores eff==0 (wrong model) = %d'
           % sum(1 for (i, a, reg, disp, v) in stores
                 if dw(VTS[v] + 4) != 0 and disp == 0))
open('_r276/lead_col4.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
