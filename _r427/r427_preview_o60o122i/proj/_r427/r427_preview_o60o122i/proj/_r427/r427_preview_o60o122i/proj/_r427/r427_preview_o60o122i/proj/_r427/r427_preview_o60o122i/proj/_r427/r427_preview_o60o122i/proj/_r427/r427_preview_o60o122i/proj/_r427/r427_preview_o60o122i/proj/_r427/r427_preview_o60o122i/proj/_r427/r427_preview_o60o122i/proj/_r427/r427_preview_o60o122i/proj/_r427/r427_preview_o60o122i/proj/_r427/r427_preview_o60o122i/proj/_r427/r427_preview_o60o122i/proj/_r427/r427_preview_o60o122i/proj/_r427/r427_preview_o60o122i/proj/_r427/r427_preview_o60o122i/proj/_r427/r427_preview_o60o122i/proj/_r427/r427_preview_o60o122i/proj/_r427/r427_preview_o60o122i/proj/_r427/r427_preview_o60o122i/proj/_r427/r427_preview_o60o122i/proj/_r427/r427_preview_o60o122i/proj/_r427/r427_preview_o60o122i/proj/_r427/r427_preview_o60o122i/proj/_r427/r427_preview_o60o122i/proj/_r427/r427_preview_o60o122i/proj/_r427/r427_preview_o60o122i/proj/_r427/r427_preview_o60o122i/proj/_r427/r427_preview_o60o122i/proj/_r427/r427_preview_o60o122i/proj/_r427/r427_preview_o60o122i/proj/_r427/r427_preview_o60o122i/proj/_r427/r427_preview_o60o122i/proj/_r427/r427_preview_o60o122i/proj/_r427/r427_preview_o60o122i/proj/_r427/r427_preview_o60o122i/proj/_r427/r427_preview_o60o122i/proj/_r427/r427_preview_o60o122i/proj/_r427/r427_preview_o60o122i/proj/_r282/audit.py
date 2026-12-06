#!/usr/bin/env python3
# R282-C audit (deepseek, read-only). Independent recomputation of claims A1..A8.
# Layout definitions taken verbatim from the dispatch card. This script writes nothing.
import sys, struct, collections, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

IMG = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
SHA = hashlib.sha256(open(IMG, 'rb').read()).hexdigest()
TSZ = 0x3df38d
TB = sec_of(0x401000)[1]
TEXT = B[TB:TB + TSZ]
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True
REGS = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']

def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td + 8)[1]
    if o is None: return None
    r = B[o:o + 96].split(b'\x00')[0]
    try: s = r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

def s32(x):
    return x - 0x100000000 if x is not None and x > 0x7fffffff else x

def opstr(ins):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_MEM:
            b = ins.reg_name(op.mem.base) or '-'
            x = ins.reg_name(op.mem.index) or '-'
            out.append('[%s+%s*%d+0x%x]' % (b, x, op.mem.scale, s32(op.mem.disp)))
        elif op.type == X86_OP_IMM:
            out.append('0x%x' % s32(op.imm))
        elif op.type == X86_OP_REG:
            out.append(ins.reg_name(op.reg))
        else:
            out.append('?')
    return ','.join(out)

# ---------------- COL inventory (all raw-backed sections, incl .text) ----------------
COL = {}
for sec in ('.text', '.rdata', '.data'):
    b, sp = raw_span(sec)
    seg = B[sec_of(b)[1]:sec_of(b)[1] + sp]
    for va in range(b, b + sp - 0x13, 4):
        if dw(va) != 0: continue
        nm = tdn(dw(va + 0xc))
        if nm: COL[va] = (s32(dw(va + 4)), nm, dw(va + 0x10), sec)
COLSET = set(COL)
print('META SHA256 %s' % SHA)
print('META TEXT raw-backed %d bytes ; capstone %s' % (TSZ, __import__('capstone').__version__))
print('META COL_by_section %s' % dict(collections.Counter(v[3] for v in COL.values())))

VT = {}
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b + sp - 4, 4):
        v = dw(va)
        if v in COLSET:
            nv = dw(va + 4)
            if nv is not None and 0x401000 <= nv < 0x401000 + TSZ:
                VT[va + 4] = v
VT_COLS = set(VT.values())

print('=== A1 ===')
print('COL_total %d' % len(COL))
print('VTABLES %d ; COLs_with_vtable %d ; COLs_without %d' % (len(VT), len(VT_COLS), len(COL) - len(VT_COLS)))
miss = sorted(COLSET - VT_COLS)
print('NO_VTABLE %s' % ' ; '.join('0x%x %s mdisp=%d chd=0x%x' % (c, COL[c][1], COL[c][0], COL[c][2]) for c in miss))
cnt = collections.Counter(VT.values())
print('COLs_with_2plus_vtables %d ; distinct_slot0_dword %d' % (len([c for c, n in cnt.items() if n > 1]), len({dw(v) for v in VT})))

CHDS = sorted({v[2] for v in COL.values() if v[2] is not None})
def chd_parse(chd):
    n = dw(chd + 8); arr = dw(chd + 0xc)
    if n is None or arr is None or not (1 <= n <= 4096): return None
    out = []
    for i in range(n):
        p = dw(arr + 4 * i)
        if p is None: return None
        nm = tdn(dw(p))
        if nm is None: return None
        out.append(dict(td=dw(p), ncb=s32(dw(p + 4)), mdisp=s32(dw(p + 8)),
                        pdisp=s32(dw(p + 0xc)), vdisp=s32(dw(p + 0x10)), name=nm))
    return out
PARSED = {}
for chd in CHDS:
    r = chd_parse(chd)
    if r: PARSED[chd] = r
NONEMPTY = sorted(PARSED); MULTI = [c for c in NONEMPTY if len(PARSED[c]) >= 2]
print('CHD_ptr_distinct %d ; CHD_parsed_nonempty %d ; CHD_len_ge2 %d ; CHD_unparsed %d'
      % (len(CHDS), len(NONEMPTY), len(MULTI), len(CHDS) - len(NONEMPTY)))

print('=== A2 ===')
ok = sum(1 for c in NONEMPTY if len(PARSED[c]) == PARSED[c][0]['ncb'] + 1)
ctl = sum(1 for c in NONEMPTY if len(PARSED[c]) == PARSED[c][0]['ncb'])
ctl2 = sum(1 for c in NONEMPTY if len(PARSED[c]) == PARSED[c][0]['ncb'] + 2)
bad = [(hex(c), PARSED[c][0]['name'], len(PARSED[c]), PARSED[c][0]['ncb']) for c in NONEMPTY if len(PARSED[c]) != PARSED[c][0]['ncb'] + 1]
print('len==ncb+1 %d / %d ; violations %d %s' % (ok, len(NONEMPTY), len(bad), bad[:5]))
print('CONTROL len==ncb %d ; CONTROL len==ncb+2 %d (both expect 0)' % (ctl, ctl2))

# ---------------- A3 ----------------
def c7_sites(vtset):
    out = []; i = 0
    while True:
        i = TEXT.find(b'\xc7', i)
        if i < 0: break
        if i + 7 <= len(TEXT):
            mr = TEXT[i + 1]; mo = mr >> 6; rg = (mr >> 3) & 7; rm = mr & 7
            if rg == 0 and mo != 3:
                p = i + 2
                if rm == 4: p += 1
                if mo == 0 and rm == 5: p += 4
                elif mo == 1: p += 1
                elif mo == 2: p += 4
                if p + 4 <= len(TEXT):
                    imm = struct.unpack_from('<I', TEXT, p)[0]
                    if imm in vtset:
                        q = i + 2 + (1 if rm == 4 else 0)
                        if mo == 2: disp = s32(struct.unpack_from('<I', TEXT, q)[0])
                        elif mo == 1: disp = struct.unpack_from('<b', TEXT, q)[0]
                        elif mo == 0 and rm == 5: disp = None
                        else: disp = 0
                        out.append((0x401000 + i, mo, rm, disp, imm))
        i += 1
    return out
SITES = c7_sites(set(VT))
cat = collections.Counter(); OTHER = []
for a, mo, rm, disp, imm in SITES:
    m = COL[VT[imm]][0]
    if disp is None: k = 'iii'
    elif disp == m: k = 'i'
    elif disp != 0 and m == 0: k = 'ii'
    elif disp == 0 and m != 0: k = 'iv'
    else: k = 'other'; OTHER.append((hex(a), disp, m, COL[VT[imm]][1]))
    cat[k] += 1
print('=== A3 ===')
print('TOTAL_mov_dword_regdisp_vtableVA %d' % len(SITES))
print('class_i_disp_eq_mdisp %d' % cat['i'])
print('class_ii_disp_ne0_mdisp_eq0 %d' % cat['ii'])
print('class_iii_absolute_disp32_base %d' % cat['iii'])
print('class_iv_disp_eq0_mdisp_ne0 %d' % cat['iv'])
print('class_fifth %d %s' % (cat['other'], OTHER[:10]))
print('SUM_FOUR %d ; equals_TOTAL %s' % (cat['i'] + cat['ii'] + cat['iii'] + cat['iv'],
                                         cat['i'] + cat['ii'] + cat['iii'] + cat['iv'] == len(SITES)))
print('NEGCTRL_shifted_vtset %d (expect 0) ; NEGCTRL_set_overlap %d (expect 0)'
      % (len(c7_sites({k + 1 for k in VT})), len({k + 1 for k in VT} & set(VT))))
print('POSCTRL_0x4105a9 %s ; distinct_vtable_imm %d ; distinct_disp %d'
      % ('present' if any(s[0] == 0x4105a9 for s in SITES) else 'MISSING', len({s[4] for s in SITES}), len({s[3] for s in SITES})))

# ---------------- A4: byte-pattern census + per-hit instruction-boundary proof ----------------
def boundary_ok(site, wide=0x800):
    """prove 'site' is an instruction boundary: some linear decode run starting right after a
    ret-int3 padding byte reaches exactly 'site'."""
    lo = max(0, site - 0x401000 - wide)
    hi = site - 0x401000
    seeds = [p + 1 for p in range(lo, hi) if TEXT[p] in (0xc3, 0xcc, 0xcb)]
    for st in seeds:
        pos = st
        while pos < hi:
            try:
                ins = next(mdd.disasm(TEXT[pos:pos + 16], 0x401000 + pos))
            except Exception:
                break
            if ins.address + ins.size - 0x401000 == hi:
                return True, ins
            if ins.address + ins.size - 0x401000 > hi:
                break
            pos += ins.size
    return False, None

def census(disp):
    pat = struct.pack('<I', disp & 0xffffffff)
    raw = []; i = 0
    while True:
        i = TEXT.find(pat, i)
        if i < 0: break
        raw.append(i); i += 1
    verified = []
    for i in raw:
        va = 0x401000 + i
        cands = []
        for back in range(1, 13):
            st = i - back
            if st < 0: continue
            try:
                ins = next(mdd.disasm(TEXT[st:st + 16], 0x401000 + st))
            except Exception:
                continue
            if ins.address <= va and ins.address + ins.size >= va + 4:
                if any(o.type == X86_OP_MEM and s32(o.mem.disp) == disp for o in ins.operands):
                    cands.append(ins)
        for ins in cands:
            bok, encl = boundary_ok(ins.address)
            if bok:
                verified.append((ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex(' '), ins.size, len(cands)))
                break
    return raw, cands if raw else [], verified
print('=== A4 ===')
for d, lab in ((0x5518, 'MAIN'), (0x6a5, 'POS-CTRL'), (0x5f5f5f, 'NEG-CTRL')):
    raw, _, ver = census(d)
    print('disp_0x%x %s pattern_hits=%d boundary_verified=%d mnemo=%s'
          % (d, lab, len(raw), len(ver), dict(collections.Counter(x[1] for x in ver))))
    for a, mn, op, by, sz, nc in ver:
        extra = ''
        if mn == 'mov' and ',' in op and op.rsplit(', ', 1)[-1].startswith('0x'):
            try: immv = int(op.rsplit(', ', 1)[-1], 16)
            except ValueError: immv = None
            if immv in VT:
                c = VT[immv]; extra = ' imm=0x%x vt_col=0x%x %s mdisp=%d' % (immv, c, COL[c][1], COL[c][0])
            else:
                extra = ' imm=0x%x NO-VTABLE' % immv
        print('   0x%x %-4s %-40s [%s]%s' % (a, mn, op, by, extra))
    if len(ver) != len(raw):
        print('   UNVERIFIED_PATTERN_POSITIONS %s' % ' '.join('0x%x' % (0x401000 + i) for i in raw if 0x401000 + i not in {x[0] for x in ver}))

# ---------------- A5 ----------------
def dump_fn(start, limit, label):
    o = sec_of(start)[1]
    print('FN %s 0x%x' % (label, start))
    for ins in mdd.disasm(B[o:o + limit], start):
        print('   0x%x %-24s %-8s %s' % (ins.address, ins.bytes.hex(' '), ins.mnemonic, opstr(ins)))
        if ins.mnemonic.startswith('ret'): break
print('=== A5 ===')
dump_fn(0x410170, 0x60, 'claimed 4-view ctor')
dump_fn(0x4105a0, 0x40, 'cross-ref ctor 0x4105a0')
for vt in (0x7e1f50, 0x7e1f34, 0x7e1f2c, 0x7e1f24, 0x7e1fbc, 0x7e1fb4):
    c = VT.get(vt)
    print('vt 0x%x -> %s' % (vt, ('COL 0x%x %s mdisp=%d chd=0x%x' % (c, COL[c][1], COL[c][0], COL[c][2])) if c else 'NO-VTABLE'))
print('COL 0x7fafc0 -> %s' % (('%s mdisp=%d chd=0x%x' % (COL[0x7fafc0][1], COL[0x7fafc0][0], COL[0x7fafc0][2])) if 0x7fafc0 in COL else 'NOT-A-COL'))
print('COL 0x7fb160 -> %s' % (('%s mdisp=%d chd=0x%x' % (COL[0x7fb160][1], COL[0x7fb160][0], COL[0x7fb160][2])) if 0x7fb160 in COL else 'NOT-A-COL'))
print('CHD 0x7fb108 (len=%d):' % len(PARSED.get(0x7fb108, [])))
for j, e in enumerate(PARSED.get(0x7fb108, [])):
    print('   slot%d name=%-26s pTD=0x%x ncb=%d mdisp=%d pdisp=%d vdisp=%d'
          % (j, e['name'], e['td'], e['ncb'], e['mdisp'], e['pdisp'], e['vdisp']))
for fld in ('mdisp', 'pdisp'):
    m = collections.defaultdict(list)
    for e in PARSED.get(0x7fb108, []): m[e[fld]].append(e['name'])
    print('CHD_0x7fb108 %s->names %s' % (fld, {k: v for k, v in sorted(m.items())}))

# ---------------- A6 ----------------
print('=== A6 ===')
def dword_occ(val):
    pat = struct.pack('<I', val); per = {}
    for nm, base, vsz, raw, rsz in SECS:
        b, sp = raw_span(nm); seg = B[raw:raw + sp]
        pos = []; j = 0
        while True:
            j = seg.find(pat, j)
            if j < 0: break
            pos.append(b + j); j += 1
        per[nm] = pos
    return per
for v in (0x410580, 0x410590, 0x4105a0, 0x7e1f70):
    per = dword_occ(v)
    print('value_0x%x total=%d %s' % (v, sum(len(x) for x in per.values()), ' '.join('%s:%d' % (k, len(x)) for k, x in per.items())))
    for k, x in per.items():
        if x: print('    %s -> %s' % (k, ' '.join('0x%x' % a for a in x[:15])))
# vtable extents (next COL-pointer slot terminates the table) for the 4 AbstractClass views
colslots = sorted(a for sec in ('.rdata', '.data') for a in [0]
                  if False)
def vt_extent(vt):
    a = vt
    while True:
        if a + 4 > 0x7e1000 + raw_span('.rdata')[1]: return None
        if dw(a) in COLSET and a != vt - 4: return a
        a += 4
        if a - vt > 0x400: return None
for vt in (0x7e1f24, 0x7e1f2c, 0x7e1f34, 0x7e1f50):
    end = vt_extent(vt)
    print('vt 0x%x extent_end=0x%x slots=%s ; idx_of_0x7e1f70=%s'
          % (vt, end or 0, ((end - vt) // 4 if end else '?'),
             ((0x7e1f70 - vt) // 4) if (end and vt <= 0x7e1f70 < end) else 'outside'))
print('vtable_0x7e1f50_slots 0..12 %s' % ' '.join('0x%x:0x%x' % (a, dw(a)) for a in range(0x7e1f50, 0x7e1f50 + 4 * 13, 4)))
print('vtable_0x7e1f24_slots 0..9 %s' % ' '.join('0x%x:0x%x' % (a, dw(a)) for a in range(0x7e1f24, 0x7e1f24 + 4 * 10, 4)))

# ---------------- A7 ----------------
print('=== A7 ===')
s1 = collections.Counter(); nm1 = {}
for chd in MULTI:
    e = PARSED[chd][1]; s1[e['td']] += 1; nm1[e['td']] = e['name']
print('CHDs_with_slot1 %d ; distinct_slot1_pTD %d' % (len(MULTI), len(s1)))
print('top %s' % ' '.join('0x%x %s x%d' % (k, nm1[k], n) for k, n in s1.most_common(6)))
print('0x823ed8 is_TD=%s tdn=%s' % (dw(0x823ed8) == TIVFT, tdn(0x823ed8)))
print('slot1_mdisp_histo %s' % dict(collections.Counter(PARSED[c][1]['mdisp'] for c in MULTI).most_common(5)))
print('slot1_pdisp_histo %s' % dict(collections.Counter(PARSED[c][1]['pdisp'] for c in MULTI).most_common(5)))
print('slot1_name_eq_slot0_name %d / %d' % (sum(1 for c in MULTI if PARSED[c][1]['name'] == PARSED[c][0]['name']), len(MULTI)))

# ---------------- A8 ----------------
print('=== A8 ===')
o = sec_of(0x6d1770)[1]
body = []
for ins in mdd.disasm(B[o:o + 0x200], 0x6d1770):
    body.append(ins)
    if ins.mnemonic.startswith('ret'): break
for ins in body:
    print('   0x%x %-24s %-8s %s' % (ins.address, ins.bytes.hex(' '), ins.mnemonic, opstr(ins)))
print('ret_sites %s' % ' '.join('0x%x' % i.address for i in body if i.mnemonic.startswith('ret')))
print('cmp_imms %s' % ' '.join('0x%x->0x%x' % (i.address, i.operands[1].imm) for i in body if i.mnemonic == 'cmp' and i.operands[1].type == X86_OP_IMM))
print('tail_before_ret %s' % ' | '.join('%s %s' % (i.mnemonic, i.op_str) for i in body[-3:]))
for base in (0x410580, 0x410590, 0x4105a0):
    o2 = sec_of(base)[1]
    lst = list(mdd.disasm(B[o2:o2 + 0x40], base))
    print('fn_0x%x %s' % (base, ' | '.join('0x%x %s %s' % (x.address, x.mnemonic, x.op_str) for x in lst[:5])))
print('0x6d1770_in_vtables %s' % ' '.join('0x%x(COL 0x%x %s mdisp=%d)' % (v, VT[v], COL[VT[v]][1], COL[VT[v]][0]) for v in sorted(VT) if dw(v) == 0x6d1770))
for vt in (0x7e195c, 0x7edfac, 0x7f108c, 0x7e1fbc):
    c = VT.get(vt); print('vt 0x%x -> %s' % (vt, ('COL 0x%x %s mdisp=%d' % (c, COL[c][1], COL[c][0])) if c else 'NO-VTABLE'))
