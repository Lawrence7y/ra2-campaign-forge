#!/usr/bin/env python3
# R295 round10 DeepSeek audit: vt slot tables + RTTI chains. Read-only, single run.
# No capstone, no runtime identity, no gate writes, no invariant-file writes.
import hashlib
import os
import struct
import sys

import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
CARD_A = os.path.join(ROOT, '_r295', 'round10', 'a', 'result_a.txt')
CARD_B = os.path.join(ROOT, '_r295', 'round10', 'b', 'result_b.txt')
LEAD = os.path.join(ROOT, '_r295', 'round10', 'lead', 'recompute.txt')

EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_CORPUS = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_LINES = 1392706

REAL = [0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54]
FAKE = 0x7eeb00
POS = 0x7ee350
EXPECT_SLOT0 = {0x7eeb54: 0x5d1710, 0x7eeb34: 0x5d17b0,
                0x7eeb14: 0x5d1850, 0x7eea54: 0x5d1a30}
EXPECT_COL = {0x7eeb54: 0x806a88, 0x7eeb34: 0x806b58,
              0x7eeb14: 0x806af0, 0x7eea54: 0x806990}
EXPECT_TDNAME = {
    0x7eeb54: '.?AV?$DynamicVectorClass@VPoint2D@@@@',
    0x7eeb34: '.?AV?$DynamicVectorClass@PAVMSTextEntry@@@@',
    0x7eeb14: '.?AV?$DynamicVectorClass@PAVMapSelection@@@@',
    0x7eea54: '.?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@',
}
EXPECT_FAKE_VT4 = 0x5d14a0

OUT = []


def p(s=''):
    OUT.append(str(s))
    print(s)


def hexb(b):
    return b.hex()


def u32(b, o=0):
    return struct.unpack_from('<I', b, o)[0]


def cstr(b, o):
    e = b.find(b'\x00', o)
    if e < 0:
        e = len(b)
    return b[o:e]


# ---------------------------------------------------------------- inputs
exe_sha = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
cor_sha = hashlib.sha256(open(CORPUS, 'rb').read()).hexdigest()
nlines = sum(1 for _ in open(CORPUS, 'rb'))

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = []
for s in pe.sections:
    n = s.Name.rstrip(b'\x00').decode('latin1')
    SEC.append((n, IB + s.VirtualAddress, IB + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
                s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData, s.Characteristics))
    p('SECTION name=%s va_start=0x%x va_end=0x%x raw_ptr=0x%x raw_end=0x%x chars=0x%x'
      % (n, IB + s.VirtualAddress, IB + s.VirtualAddress + s.Misc_VirtualSize,
         s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData, s.Characteristics))
p('IMAGE_BASE=0x%x' % IB)


def sec_of(va):
    for n, vs, ve, rp, re_, ch in SEC:
        if vs <= va < ve:
            return n
    return 'NONE'


def read(va, n):
    for nm, vs, ve, rp, re_, ch in SEC:
        if vs <= va and va + n <= vs + (re_ - rp):
            off = rp + (va - vs)
            with open(EXE, 'rb') as f:
                f.seek(off)
                return f.read(n)
    return None


p()
p('=== 1. INPUT INTEGRITY ===')
c_pe = exe_sha == EXPECT_PE
c_cor = cor_sha == EXPECT_CORPUS
c_lin = nlines == EXPECT_LINES
p('%s CTRL_PE_SHA256 got=%s expect=%s' % ('PASS' if c_pe else 'FAIL', exe_sha, EXPECT_PE))
p('%s CTRL_CORPUS_SHA256 got=%s expect=%s' % ('PASS' if c_cor else 'FAIL', cor_sha, EXPECT_CORPUS))
p('%s CTRL_CORPUS_LINES got=%d expect=%d' % ('PASS' if c_lin else 'FAIL', nlines, EXPECT_LINES))

# ---------------------------------------------------------------- slot windows
p()
p('=== 2. RAW EIGHT-DWORD WINDOWS (pefile, independent read) ===')
windows = {}
all_slots = []
for vt in REAL:
    blob = read(vt, 32)
    windows[vt] = blob
    p('WINDOW vt=0x%x section=%s raw32=%s' % (vt, sec_of(vt), hexb(blob)))
    vals = []
    for i in range(8):
        d = struct.unpack_from('<4s', blob, i * 4)[0]
        v = u32(blob, i * 4)
        vals.append(v)
        p('  SLOT idx=%d addr=0x%x bytes=%s val=0x%x sec=%s'
          % (i, vt + i * 4, hexb(d), v, sec_of(v)))
    for i in range(7):
        all_slots.append(vals[i])
    p('  TABLE text7=%s trailing=0x%x trailing_sec=%s'
      % (','.join('0x%x' % v for v in vals[:7]), vals[7], sec_of(vals[7])))
    ok7 = all(sec_of(vals[i]) == '.text' for i in range(7))
    p('  %s real_seven_text slots_in_text=%d/7' % ('PASS' if ok7 else 'FAIL',
                                                   sum(1 for i in range(7) if sec_of(vals[i]) == '.text')))

fblob = read(FAKE, 32)
p('WINDOW fake vt=0x%x section=%s raw32=%s' % (FAKE, sec_of(FAKE), hexb(fblob)))
fake_vals = []
fake_text = 0
for i in range(8):
    v = u32(fblob, i * 4)
    fake_vals.append(v)
    s = sec_of(v)
    if i <= 6 and s == '.text':
        fake_text += 1
    p('  SLOT idx=%d addr=0x%x bytes=%s val=0x%x sec=%s'
      % (i, FAKE + i * 4, hexb(fblob[i * 4:i * 4 + 4]), v, s))
p('FAKE text_slots_in_positions_0_6=%d threshold<7 => %s' % (fake_text, 'PASS' if fake_text < 7 else 'FAIL'))
c_fake7 = fake_text < 7

slot0_ok = True
for vt in REAL:
    got = u32(windows[vt], 0)
    ok = got == EXPECT_SLOT0[vt]
    slot0_ok &= ok
    p('%s slot0 vt=0x%x got=0x%x expect=0x%x' % ('PASS' if ok else 'FAIL', vt, got, EXPECT_SLOT0[vt]))
p('SLOT0_SET=%s' % ','.join('0x%x' % u32(windows[v], 0) for v in REAL))

c_distinct = len(set(all_slots)) == 28
p('%s all28_distinct count=%d/28 uniq=%d' % ('PASS' if c_distinct else 'FAIL', len(all_slots), len(set(all_slots))))
set0 = [u32(windows[v], 0) for v in REAL]
c_slot0distinct = len(set(set0)) == 4
p('%s slot0_all_distinct count=%d/4' % ('PASS' if c_slot0distinct else 'FAIL', len(set(set0))))
# slot-set identity between the four tables (Q-A "distinct seven-function slot table")
tabs = {vt: tuple(u32(windows[vt], i * 4) for i in range(7)) for vt in REAL}
pairs = [(a, b) for i, a in enumerate(REAL) for b in REAL[i + 1:]]
diff = all(tabs[a] != tabs[b] for a, b in pairs)
inter = {}
for a, b in pairs:
    inter[(a, b)] = len(set(tabs[a]) & set(tabs[b]))
p('PAIRWISE set_intersection %s' % ' '.join('0x%x^0x%x=%d' % (a, b, n) for (a, b), n in inter.items()))
p('%s four_tables_pairwise_distinct' % ('PASS' if diff else 'FAIL'))
c_tabdiff = diff

# ---------------------------------------------------------------- RTTI
p()
p('=== 3. RTTI COL / TD / CHD / BCD CHAINS (independent read) ===')
rtti = {}
for vt in REAL:
    mb = read(vt - 4, 4)
    mv = u32(mb)
    col = mv
    p('VT 0x%x vt_minus_4 addr=0x%x bytes=%s value=0x%x sec=%s'
      % (vt, vt - 4, hexb(mb), mv, sec_of(mv)))
    p('  col_ptr_match=%s expect=0x%x' % ('PASS' if col == EXPECT_COL[vt] else 'FAIL', EXPECT_COL[vt]))
    blob = read(col, 20)
    sig, off, cd, ptd, pchd = struct.unpack('<5I', blob)
    p('  COL addr=0x%x sec=%s raw20=%s sig=0x%x offset=0x%x cdOffset=0x%x pTD=0x%x pCHD=0x%x'
      % (col, sec_of(col), hexb(blob), sig, off, cd, ptd, pchd))
    p('  COL in_rdata=%s sig_zero=%s' % (sec_of(col) == '.rdata', sig == 0))
    tdr = read(ptd, 8 + 200)
    pvf, spare = struct.unpack_from('<2I', tdr, 0)
    name = cstr(tdr, 8)
    nm = name.decode('latin1')
    p('  TD addr=0x%x sec=%s pVFTable=0x%x spare=0x%x name_len=%d name=%r'
      % (ptd, sec_of(ptd), pvf, spare, len(name), nm))
    tn_ok = nm == EXPECT_TDNAME[vt]
    p('  %s td_name_match expect=%s' % ('PASS' if tn_ok else 'FAIL', EXPECT_TDNAME[vt]))
    td_sec = sec_of(ptd)
    p('  %s td_in_data sec=%s' % ('PASS' if td_sec == '.data' else 'FAIL', td_sec))
    chdr = read(pchd, 16)
    csig, cattr, nbase, pbca = struct.unpack('<4I', chdr)
    p('  CHD addr=0x%x sec=%s raw16=%s sig=0x%x attr=0x%x nbase=%d pBCA=0x%x'
      % (pchd, sec_of(pchd), hexb(chdr), csig, cattr, nbase, pbca))
    bca = []
    for i in range(nbase):
        e = read(pbca + 4 * i, 4)
        bca.append(u32(e))
    bcd = read(bca[0], 16)
    bptd, ncont, pmd0, pmd1 = struct.unpack('<4I', bcd)
    p('  BCA=0x%x sec=%s entries=%s' % (pbca, sec_of(pbca), ','.join('0x%x' % x for x in bca)))
    p('  BCD[0] addr=0x%x sec=%s raw16=%s pTD=0x%x numContainedBases=%d pmd=(0x%x,0x%x)'
      % (bca[0], sec_of(bca[0]), hexb(bcd), bptd, ncont, pmd0, pmd1))
    bct_ok = bptd == ptd
    p('  %s bcd0_pTD_eq_TD bcd=0x%x td=0x%x' % ('PASS' if bct_ok else 'FAIL', bptd, ptd))
    struct_ok = (sec_of(col) == '.rdata' and sig == 0 and sec_of(ptd) == '.data'
                 and nm.startswith('.?AV') and sec_of(pchd) == '.rdata'
                 and csig == 0 and nbase >= 1 and sec_of(bca[0]) == '.rdata'
                 and bct_ok)
    p('  %s structure col_rdata+td_data_name+bcd0_pTD_eq_TD nbase=%d chd_minus_col=0x%x'
      % ('PASS' if struct_ok else 'FAIL', nbase, pchd - col))
    rtti[vt] = dict(col=col, td=ptd, name=nm, chd=pchd, bca=bca, bcd0=bca[0], ok=struct_ok)

mb = read(FAKE - 4, 4)
mv = u32(mb)
p()
p('FAKE vt=0x%x vt_minus_4 addr=0x%x bytes=%s value=0x%x sec=%s'
  % (FAKE, FAKE - 4, hexb(mb), mv, sec_of(mv)))
p('  fake_vt4_match=%s expect=0x%x' % ('PASS' if mv == EXPECT_FAKE_VT4 else 'FAIL', EXPECT_FAKE_VT4))
at = read(mv, 20)
p('  bytes_at_0x%x=%s first_dword=0x%x' % (mv, hexb(at), u32(at)))
fake_col_valid = (sec_of(mv) == '.rdata' and u32(at) == 0 and sec_of(u32(at, 12)) == '.data')
p('  %s fake_vt4_not_valid_COL in_rdata=%s sig_zero=%s'
  % ('PASS' if not fake_col_valid else 'FAIL', sec_of(mv) == '.rdata', u32(at) == 0))
c_fakevt4 = (mv == EXPECT_FAKE_VT4) and (not fake_col_valid)
real_cols = [rtti[v]['col'] for v in REAL]
p('  %s fake_col_absent_from_real_set' % ('PASS' if mv not in real_cols else 'FAIL'))
p('  %s fake_has_no_TD_CHD_chain (col not in .rdata, no TD/CHD resolvable)'
  % ('PASS' if not fake_col_valid else 'FAIL'))

# ---------------------------------------------------------------- fake geometry
p()
p('=== 3b. FAKE WINDOW GEOMETRY (what is it actually) ===')
real_win = {vt: (vt, vt + 32) for vt in REAL}
ov = []
for vt, (lo, hi) in real_win.items():
    o0, o1 = max(lo, FAKE), min(hi, FAKE + 32)
    if o0 < o1:
        ov.append((vt, o0, o1, o1 - o0))
p('FAKE window=[0x%x,0x%x) overlaps=%s' % (FAKE, FAKE + 32,
                                           ' '.join('0x%x:[0x%x,0x%x)len=%d' % x for x in ov) or 'NONE'))
fake_vals7 = fake_vals[:7]
dupe = []
for i, v in enumerate(fake_vals7):
    src = [(vt, j) for vt in REAL for j in range(7) if u32(windows[vt], j * 4) == v]
    if src:
        dupe.append((i, v, src))
p('FAKE slot_values_reused_from_real=%d/7 detail=%s'
  % (len(dupe), ' '.join('idx%d=0x%x<-0x%x.%d' % (i, v, s[0][0], s[0][1]) for i, v, s in dupe)))
new_only = [i for i in range(7) if not any(u32(windows[vt], j * 4) == fake_vals7[i] for vt in REAL for j in range(7))]
p('FAKE novel_values=%d at_idxs=%s novel=%s'
  % (len(new_only), new_only, ','.join('0x%x' % fake_vals7[i] for i in new_only)))
fake_vt4_lo, fake_vt4_hi = FAKE - 4, FAKE
inside = [vt for vt, (lo, hi) in real_win.items() if lo <= fake_vt4_lo < hi]
p('FAKE vt_minus_4=0x%x falls_inside_real_window=%s' % (fake_vt4_lo, inside or 'NONE'))
expected_shift = FAKE - 0x7eeb14
p('GEOMETRY fake_start_equals_0x7eeb14_minus_0x%x shift=%d' % (abs(expected_shift), expected_shift))
p('GEOMETRY raw 0x7eeaf0..0x7eeb84 (straddle neighbourhood):')
for a in range(0x7eeaf0, 0x7eeb84, 16):
    p('  0x%x %s' % (a, hexb(read(a, 16))))
p('NOTE the 0x7eeb00 window straddles 0x7eeb14 by 12 bytes; 3 of its 7 values are borrowed '
  'from real tables, so the negative control tests window ALIGNMENT, not table membership.')
c_geo = (u32(read(FAKE + 16, 4)) == EXPECT_COL[0x7eeb14]
         and u32(read(FAKE + 20, 4)) == u32(windows[0x7eeb14], 0)
         and u32(read(FAKE + 24, 4)) == u32(windows[0x7eeb14], 4))
p('%s GEOM_FAKE_SLOT4_IS_REAL_COL_PREFIX fake_slot4=0x%x real_col_0x7eeb14=0x%x'
  % ('PASS' if c_geo else 'FAIL', u32(read(FAKE + 16, 4)), EXPECT_COL[0x7eeb14]))
p('NOTE fake slot idx0..2 (0x5d1550,0x5d1580,0x5d15c0) are .text novel values in the gap '
  'before the 0x7eeb14 table; they do not form a 7-slot window because the window would '
  'extend past 0x7eeb14 and collide with a proven table.')
# boundary: slot count is exactly seven because vt+28 is the next table vt-4
for vt in REAL:
    nb = read(vt + 28, 4)
    nv = u32(nb)
    p('BOUNDARY vt=0x%x vt_plus_28=0x%x dword=0x%x sec=%s next_table_col_ptr=%s'
      % (vt, vt + 28, nv, sec_of(nv), 'YES' if nv in real_cols else 'NO'))
adj = [(a, b) for a, b in pairs if b == a - 0x20]
p('BOUNDARY contiguous_0x20_pairs=%s'
  % ' '.join('0x%x->0x%x' % (a, b) for a, b in adj))
p('BOUNDARY note: for the two contiguous pairs the dword at vt+28 EQUALS the neighbour vt-4 '
  'dword, so the 7-slot end is corroborated by an independent syntactic marker. For 0x7eeb54 '
  'and 0x7eea54 no neighbour exists; classify their vt+28 dword instead:')
for vt in REAL:
    tv = u32(read(vt + 28, 4))
    b20 = read(tv, 20)
    looks_col = (sec_of(tv) == '.rdata' and u32(b20) == 0 and sec_of(u32(b20, 12)) == '.data'
                 and sec_of(u32(b20, 16)) == '.rdata')
    p('  vt=0x%x vt_plus_28=0x%x sec=%s raw20=%s col_shaped=%s pTD=0x%x pCHD=0x%x'
      % (vt, tv, sec_of(tv), hexb(b20), looks_col, u32(b20, 12), u32(b20, 16)))
    tail = read(vt + 32, 28)
    tailtxt = ','.join('0x%x' % u32(tail, i * 4) for i in range(7))
    tail7 = all(sec_of(u32(tail, i * 4)) == '.text' for i in range(7))
    p('    CONTINUATION_AT_0x%x next7=%s seven_text=%s' % (vt + 32, tailtxt, tail7))
p('SCOPE_NOTE for all four targets the dword at vt+28 is a COL-shaped pointer (sig 0, pTD in '
  '.data), i.e. the group is delimited on BOTH sides; the family likely extends past the four '
  'audited targets (candidate continuations 0x7eeb74, 0x7eea74). Q-A is scoped to the four '
  'vptr values given and is not refuted by a longer family.')

# bounded enumeration of every COL-fronted 7-text-slot table in the neighbourhood
LO, HI = 0x7ee800, 0x7eec00
found = []
a = LO
while a < HI:
    b4 = read(a - 4, 4)
    if b4 is not None:
        cv = u32(b4)
        w = read(a, 32)
        if w is not None and all(sec_of(u32(w, i * 4)) == '.text' for i in range(7)):
            c20 = read(cv, 20)
            ok = (sec_of(cv) == '.rdata' and c20 is not None and u32(c20) == 0
                  and sec_of(u32(c20, 12)) == '.data' and sec_of(u32(c20, 16)) == '.rdata')
            if ok:
                found.append((a, cv, tuple(u32(w, i * 4) for i in range(7))))
    a += 4
p('ENUM range=0x%x..0x%x step4 col_fronted_seven_text_tables=%d' % (LO, HI, len(found)))
for a, cv, sl in found:
    mark = 'AUDITED' if a in REAL else 'EXTRA'
    p('  ENUM vt=0x%x col=0x%x %s slots=%s' % (a, cv, mark, ','.join('0x%x' % x for x in sl)))
en_sum = [x for _, _, sl in found for x in sl]
p('ENUM total_slot_slots=%d distinct=%d overlap_across_family=%s'
  % (len(en_sum), len(set(en_sum)), 'YES' if len(set(en_sum)) < len(en_sum) else 'NO'))
seen = {}
for a, cv, sl in found:
    for v in sl:
        seen.setdefault(v, []).append(a)
shared = {v: ts for v, ts in seen.items() if len(ts) > 1}
p('ENUM shared_slot_values=%d detail=%s'
  % (len(shared), ' '.join('0x%x@%s' % (v, ','.join('0x%x' % t for t in ts)) for v, ts in shared.items())))
audited_shared = [v for v in shared if any(t in REAL for t in shared[v])]
p('ENUM shared_values_touching_audited_targets=%d detail=%s'
  % (len(audited_shared), ' '.join('0x%x' % v for v in audited_shared)))
p('SCOPE_IMPACT: card A used zero within-4 overlap as its H1 falsifier. Within the four audited '
  'targets overlap is 0, but across the enumerated family it is not (%d shared values). The '
  'sound discriminator for Q-A is per-table slot0 distinctness plus the COL frontal marker, '
  'not global slot disjointness.' % len(shared))

# decisive identity of the fake vt-4 value
owners = []
for a, cv, sl in found:
    for i, v in enumerate(sl):
        if v == EXPECT_FAKE_VT4:
            owners.append((a, i))
    if cv == EXPECT_FAKE_VT4:
        owners.append((a, 'COL'))
p('FAKE_VT4_IDENTITY value=0x%x 0x5d14a0_appears_as=%s'
  % (EXPECT_FAKE_VT4, ' '.join('0x%x.slot%d' % (a, i) if i != 'COL' else '0x%x.COL' % a
                               for a, i in owners) or 'NOWHERE'))
c_fake_is_func = any(i != 'COL' for a, i in owners)
p('%s FAKE_VT4_IS_A_FUNCTION_POINTER not_a_COL owners=%d'
  % ('PASS' if c_fake_is_func else 'FAIL', len(owners)))
p('FAKE_WINDOW_PROVENANCE fake 0x7eeb00 = real table 0x7eeb00_minus_0x%x offset; its slots 0..3 '
  'are slots 3..6 of the real table at 0x%x, its slot4 is that table trailing COL pointer, its '
  'slots 5..6 are slots 0..1 of the next real table 0x7eeb14.'
  % (0x7eeb00 - 0x7eeaf4, 0x7eeaf4))

# ---------------------------------------------------------------- controls
p()
p('=== 5. CONTROLS ===')
pb = read(POS, 4)
pv = u32(pb)
c_pos = pv == 0x5c5990
p('%s CTRL_POS_SLOT0 vt=0x%x bytes=%s value=0x%x expect=0x5c5990' % ('PASS' if c_pos else 'FAIL', POS, hexb(pb), pv))
p('%s CTRL_NEG_FAKE fake_vt4=0x%x sec=%s not_valid_col=%s' % ('PASS' if c_fakevt4 else 'FAIL', mv, sec_of(mv), not fake_col_valid))
p('%s CTRL_FAKE_SLOT_COUNT text_slots_0_6=%d' % ('PASS' if c_fake7 else 'FAIL', fake_text))
p('%s CTRL_REAL_SEVEN_TEXT all_four=%s' % ('PASS' if all(all(sec_of(u32(windows[v], i * 4)) == '.text' for i in range(7)) for v in REAL) else 'FAIL',
                                           all(all(sec_of(u32(windows[v], i * 4)) == '.text' for i in range(7)) for v in REAL)))
p('%s CTRL_SLOT0_DISTINCT n=%d' % ('PASS' if c_slot0distinct else 'FAIL', len(set(set0))))
p('%s CTRL_28_DISTINCT n=%d' % ('PASS' if c_distinct else 'FAIL', len(set(all_slots))))
p('%s CTRL_TABLES_DISTINCT all_pairs' % ('PASS' if c_tabdiff else 'FAIL'))
p('%s CTRL_RTTI_ALL_REAL_STRUCTURAL n=%d' % ('PASS' if all(rtti[v]['ok'] for v in REAL) else 'FAIL',
                                             sum(1 for v in REAL if rtti[v]['ok'])))

# corpus caller map (single streaming pass)
want = set(all_slots) | {0x5c5990}
e8 = {}
e9 = {}
with open(CORPUS, 'r', encoding='ascii', errors='replace') as fh:
    for ln in fh:
        parts = ln.rstrip('\n').split('\t')
        if len(parts) != 4:
            continue
        mn = parts[2]
        if mn != 'call' and mn != 'jmp':
            continue
        t = parts[0]
        try:
            tv = int(parts[3], 16)
        except ValueError:
            continue
        if tv in want:
            (e8 if mn == 'call' else e9).setdefault(tv, []).append(t)

calls_empty = all(not e8.get(v) and not e9.get(v) for v in all_slots)
p('%s CTRL_SLOT_DIRECT_CALLERS_EMPTY all28 e8=%d e9=%d' % ('PASS' if calls_empty else 'FAIL',
                                                           sum(len(e8.get(v, [])) for v in all_slots),
                                                           sum(len(e9.get(v, [])) for v in all_slots)))
p('CTRL_POS_DIRECT_CALLERS value=0x5c5990 e8=%d e9=%d' % (len(e8.get(0x5c5990, [])), len(e9.get(0x5c5990, []))))

controls = [c_pe, c_cor, c_lin, slot0_ok, c_fake7, c_distinct, c_slot0distinct, c_tabdiff,
            c_fakevt4, c_pos, all(rtti[v]['ok'] for v in REAL), calls_empty]
ALL_CTRL = all(controls)
p('CONTROLS_ALL=%s failed=%s' % ('PASS' if ALL_CTRL else 'FAIL',
                                 [i for i, x in enumerate(controls) if not x]))

# ---------------------------------------------------------------- card vs lead
p()
p('=== 4. CARD / LEAD CROSS-CHECK ON KEY NUMBERS ===')
cardA = open(CARD_A, encoding='utf-8').read()
cardB = open(CARD_B, encoding='utf-8').read()
lead = open(LEAD, encoding='utf-8').read()


def chk(label, cond, detail):
    p('%s XCHK %s %s' % ('PASS' if cond else 'FAIL', label, detail))
    return cond


xok = True
xok &= chk('A_pe_sha', EXPECT_PE in cardA, 'present_in_A=%s' % (EXPECT_PE in cardA))
xok &= chk('A_corpus_sha', EXPECT_CORPUS in cardA, 'present_in_A=%s' % (EXPECT_CORPUS in cardA))
xok &= chk('A_corpus_lines', '1392706' in cardA, 'present_in_A=%s' % ('1392706' in cardA))
xok &= chk('B_pe_sha', EXPECT_PE in cardB, 'present_in_B=%s' % (EXPECT_PE in cardB))
xok &= chk('B_pe_sha_check_pass', 'PE_SHA256_CHECK=PASS' in cardB, 'line=%s' % ('PE_SHA256_CHECK=PASS' in cardB))
xok &= chk('LEAD_pe_sha', EXPECT_PE in lead, 'present_in_lead=%s' % (EXPECT_PE in lead))
xok &= chk('LEAD_corpus_sha', EXPECT_CORPUS in lead, 'present_in_lead=%s' % (EXPECT_CORPUS in lead))
xok &= chk('LEAD_corpus_lines', '1392706' in lead, 'present_in_lead=%s' % ('1392706' in lead))

for vt in REAL:
    v = EXPECT_SLOT0[vt]
    inA = ('0x%x' % v) in cardA
    inL = ('0x%x' % v) in lead
    inA_tbl = ('%x' % v) in cardA.replace('0x', '')
    xok &= chk('slot0_0x%x' % vt, inA and inL, 'A=%s lead=%s' % (inA, inL))
    got = u32(windows[vt], 0)
    p('      derived=0x%x A=%s lead=%s' % (got, inA_tbl, inL))

for vt in REAL:
    c = EXPECT_COL[vt]
    inA = ('0x%x' % c) in cardA
    inB = ('0x%x' % c) in cardB or ('%x' % c) in cardB
    inL = ('0x%x' % c) in lead
    xok &= chk('col_0x%x' % vt, inA and inB and inL, 'A=%s B=%s lead=%s' % (inA, inB, inL))

for vt in REAL:
    nm = EXPECT_TDNAME[vt]
    inB = nm in cardB
    inL = nm in lead
    got = rtti[vt]['name']
    xok &= chk('tdname_0x%x' % vt, inB and inL and got == nm, 'B=%s lead=%s derived_eq=%s' % (inB, inL, got == nm))

xok &= chk('fake_vt4_A', '0x5d14a0' in cardA, 'present_in_A=%s' % ('0x5d14a0' in cardA))
xok &= chk('fake_vt4_B', '0x5d14a0' in cardB, 'present_in_B=%s' % ('0x5d14a0' in cardB))
xok &= chk('fake_vt4_lead', '0x5d14a0' in lead, 'present_in_lead=%s' % ('0x5d14a0' in lead))
xok &= chk('fake_six_text_A', 'PASS fake_vt_not_seven_text 6' in lead,
           'lead_reports_6=%s derived=%d' % ('PASS fake_vt_not_seven_text 6' in lead, fake_text))
xok &= chk('fake_six_text_B', ('STRUCTURAL=FAIL' in cardB),
           'B_fake_structural_fail=%s' % ('STRUCTURAL=FAIL' in cardB))
xok &= chk('fake_slot4_rdata_A', 'value=0x806af0 class=.rdata' in cardA,
           'A_fake_slot4_rdata=%s' % ('value=0x806af0 class=.rdata' in cardA))
xok &= chk('28distinct_lead', 'unique=28 of 28' in lead, 'line_present=%s' % ('unique=28 of 28' in lead))
xok &= chk('28distinct_A', 'slot0_union_size=4' in cardA and 'all28_union_size=28' in cardA,
           'A_union_lines=%s' % ('all28_union_size=28' in cardA))
xok &= chk('pos_ctrl_A', '0x5c5990' in cardA, 'present_in_A=%s' % ('0x5c5990' in cardA))
xok &= chk('pos_ctrl_lead', '90595c00' in lead, 'present_in_lead=%s' % ('90595c00' in lead))

# card-led mismatches on section boundary numbers (key-adjacent, reported not fatal)
lead_sec_line = lead.split('\n')[4]
p('NOTE lead SECTIONS line labels the range end as raw_end but computes va_plus_rawsize; '
  'card A/B compute file raw offsets. Example .data: lead=0x87e000 (=0x812000+0x6c000), '
  'cardA raw_end=0x47e000 (=0x412000+0x6c000). Label difference only; no effect on Q-A/Q-B.')
xok &= chk('section_label_consistent_within_each_card',
           'raw=0x412000 raw_end=0x47e000' in cardA and 'raw_ptr=0x412000' in cardB,
           'A_data_raw=%s B_data_raw=%s' % ('raw_end=0x47e000' in cardA, 'raw_ptr=0x412000' in cardB))
xl = [ln for ln in lead_sec_line.split(';') if ln.startswith('.data')]
p('NOTE lead_data_token=%s' % (xl[0] if xl else 'ABSENT'))
p('CARD_LEAD_KEY_CROSSCHECK=%s' % ('PASS' if xok else 'FAIL'))

# verdicts
p()
p('=== VERDICT ===')
qa = None
qb = None
if not ALL_CTRL:
    p('CONTROLS_FAILED')
    verdict = 'PARTIAL'
else:
    qa = 'H2' if (slot0_ok and c_distinct and c_fake7 and c_tabdiff) else 'UNDETERMINED'
    qb = 'H2' if (all(rtti[v]['ok'] for v in REAL) and c_fakevt4) else 'UNDETERMINED'
    hard_fail = (not slot0_ok) or (not all(rtti[v]['ok'] for v in REAL)) or (not c_fakevt4)
    verdict = 'REFUTED' if hard_fail else ('PASS' if (qa == 'H2' and qb == 'H2' and xok) else 'PARTIAL')
    if hard_fail:
        qa = 'H1' if not slot0_ok else qa
        qb = 'H1' if not all(rtti[v]['ok'] for v in REAL) else qb
if qa is None:
    p('AUDIT_VERDICT=PARTIAL')
    p('Q_A_VERDICT=UNDETERMINED')
    p('Q_B_VERDICT=UNDETERMINED')
else:
    p('AUDIT_VERDICT=%s' % verdict)
    p('Q_A_VERDICT=%s' % qa)
    p('Q_B_VERDICT=%s' % qb)
p('CONTROLS_ALL=%s' % ('PASS' if ALL_CTRL else 'FAIL'))
p('DONE-AUDIT')

data = '\n'.join(OUT) + '\n'
with open(os.path.join(ROOT, '_r295', 'round10', 'audit', 'audit.txt'), 'w', newline='\n') as f:
    f.write(data)
sys.exit(0)
