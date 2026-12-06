"""R247-E1 exec independent reproduction, all 7 groups in one run.
Read-only on all existing files; writes only its own stdout/output under _r247_r17/e1/.
No disassembly, no detail=True, no full .text resident.
"""
import sys, collections, json, math, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *

OUT = []
def P_(s=''):
    print(s); OUT.append(str(s))

def verdict(name, mine, claimed):
    ok = (mine == claimed)
    P_('  [%s] %s: mine=%r claimed=%r' % ('PASS' if ok else 'DIFF', name, mine, claimed))
    return ok

RES = []
def CHK(name, mine, claimed):
    ok = verdict(name, mine, claimed)
    RES.append((name, ok, mine, claimed))
    return ok

P_('=== R247-E1 exec independent reproduction ===')
pe = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
P_('pe_sha256: ' + hashlib.sha256(open(pe,'rb').read()).hexdigest())
P_('COLS=%d VTS=%d P=%d' % (len(COLS), len(VTS), len(P)))

# Attach host class td to every BCA record (records in P[X]['recs'] lack it).
ALL_RECS = []
for X in P:
    for r in P[X]['recs']:
        rr = dict(r); rr['host'] = X
        ALL_RECS.append(rr)

# ---- Group 1: position census -----------------------------------------
# For each class X, group its BCA records by (X, dd(mdisp)).
recat = collections.defaultdict(list)
for r in ALL_RECS:
    if r['ptd'] is None or r['mdisp'] is None:
        continue
    recat[(r['host'], dd(r['mdisp']))].append(r)
allpos = set(recat)
P_('\n--- G1 position census ---')
pos_total = len(allpos)
CHK('G1 distinct (X,offset) positions', pos_total, 1235)

# A (X,offset) position "has COL" if there exists a COL whose host td is X and mdisp==offset.
cols_at = collections.defaultdict(set)   # (X,offset) -> set of col addresses
for c, cv in COLS.items():
    cols_at[(cv['td'], dd(cv['mdisp']))].add(c)
pos_with_col = sum(1 for k in allpos if k in cols_at)
CHK('G1 positions with a COL', pos_with_col, 1214)

# "has COL but no BCA record at that offset": COL-derived positions minus BCA-derived positions.
colpos = set(cols_at)
col_without_bca = colpos - allpos
CHK('G1 COL-positions without any BCA record', len(col_without_bca), 0)
P_('  COL-derived distinct positions total=%d ; BCA-derived=%d' % (len(colpos), len(allpos)))
P_('  BCA-only=%d COL-only=%d' % (len(allpos - colpos), len(col_without_bca)))

# ---- Group 2: 34 missing types + V/U cross-table -----------------------
bca_ptds = set(r['ptd'] for r in ALL_RECS if r['ptd'])
missing = bca_ptds - set(P)
NEG5_names = [
    '.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@',
    '.?AVCComObjectRootBase@ATL@@',
    '.?AVStageClass@@', '.?AVFlasherClass@@', '.?AVBounceClass@@',
]
# The 8 LOC/interface types from STATUS_BOARD.md:192 (all 'U' structs).
LOC8_names = [
    '.?AUIRTTITypeInfo@@', '.?AUILocomotion@@', '.?AUIPiggyback@@',
    '.?AUIFlyControl@@', '.?AUILinkStream@@', '.?AUIConnectionPointContainer@@',
    '.?AUIPublicHouse@@', '.?AUIHouse@@',
]
def vu(td):
    n = nm(td)
    if n.startswith('.?AV'): return 'V'
    if n.startswith('.?AU'): return 'U'
    return '?'
missing_by_name = {nm(t): t for t in missing}
P_('\n--- G2 34 missing types V/U cross-table ---')
CHK('G2 count of missing types', len(missing), 34)
NEG5 = [missing_by_name[n] for n in NEG5_names if n in missing_by_name]
LOC8 = [missing_by_name[n] for n in LOC8_names if n in missing_by_name]
REST = [t for t in missing if t not in set(NEG5) | set(LOC8)]
P_('  NEG5 resolved=%d LOC8 resolved=%d REST=%d' % (len(NEG5), len(LOC8), len(REST)))
def cell(ts, label):
    c = collections.Counter(vu(t) for t in ts)
    P_('  %-8s n=%d V=%d U=%d ?=%d' % (label, len(ts), c['V'], c['U'], c['?']))
    return c
cNEG = cell(NEG5, 'NEG5'); cLOC = cell(LOC8, 'LOC8'); cREST = cell(REST, 'REST')
CHK('G2 NEG5 all V', (cNEG['V'], cNEG['U']), (5, 0))
CHK('G2 LOC8 all U', (cLOC['V'], cLOC['U']), (0, 8))
CHK('G2 REST V/U', (cREST['V'], cREST['U']), (5, 16))
# hypergeometric: 5 designated all in 10 V among 34 with 10 V/24 U
N, K, n = 34, 10, 5
pNEG = math.comb(K, n) / math.comb(N, n)
P_('  hypergeom P(5 designated all in 10 V of 34) = %.6g' % pNEG)
CHK('G2 hypergeom P(NEG5)', round(pNEG, 6), 0.000906)
N, K, n = 34, 24, 8
pLOC = math.comb(K, n) / math.comb(N, n)
P_('  hypergeom P(8 designated all in 24 U of 34) = %.6g' % pLOC)
# Lead stated 4.05e-2 = 0.0405 (3 significant figures); compare at that precision.
CHK('G2 hypergeom P(LOC8) (3 s.f.)', round(pLOC, 4), 0.0405)

# ---- Group 3: nonzero-offset records (pTD not a class, mdisp>0) --------
P_('\n--- G3 nonzero-offset records ---')
nz = [r for r in ALL_RECS
      if r['ptd'] is not None and r['ptd'] not in P and dd(r['mdisp']) is not None and dd(r['mdisp']) > 0]
CHK('G3 total nonzero-offset records', len(nz), 228)
nzpos = [(r['host'], dd(r['mdisp'])) for r in nz]
P_('  distinct (X,offset) among them: %d' % len(set(nzpos)))
CHK('G3 distinct (X,offset)', len(set(nzpos)), 122)
hascol = sum(1 for r in nz if (r['host'], dd(r['mdisp'])) in cols_at)
nocol = len(nz) - hascol
CHK('G3 records with COL', hascol, 202)
CHK('G3 records without COL', nocol, 26)
pd_hist = collections.Counter(hex(r['pdisp']) if r['pdisp'] is not None else None for r in nz)
P_('  pdisp histogram (all records): %r' % dict(pd_hist))
pd_hist_h = collections.Counter(hex(r['pdisp']) if r['pdisp'] is not None else None for r in nz if (r['host'], dd(r['mdisp'])) in cols_at)
pd_hist_n = collections.Counter(hex(r['pdisp']) if r['pdisp'] is not None else None for r in nz if (r['host'], dd(r['mdisp'])) not in cols_at)
P_('  pdisp hist WITH COL: %r' % dict(pd_hist_h))
P_('  pdisp hist NO COL: %r' % dict(pd_hist_n))
CHK('G3 all pdisp == -1 (0xffffffff)', set(pd_hist) == {'0xffffffff'}, True)

# ---- Group 4: triplet histogram of 260 nonzero-offset COLs and 954 main COLs
P_('\n--- G4 COL triplet histogram ---')
main_cols = [c for c, cv in COLS.items() if cv['mdisp'] == 0]
nz_cols = [c for c, cv in COLS.items() if cv['mdisp'] != 0]
CHK('G4 count main COLs (mdisp==0)', len(main_cols), 954)
CHK('G4 count nonzero-offset COLs', len(nz_cols), 260)
def trip_hist(cols):
    h = collections.Counter()
    for c in cols:
        h[(rd32(c+0), rd32(c+4), rd32(c+8))] += 1
    return h
P_('  nonzero COL triplets (sig,off,cdOff):')
for k, v in trip_hist(nz_cols).most_common(): P_('    %r : %d' % (k, v))
P_('  main COL triplets:')
for k, v in trip_hist(main_cols).most_common(): P_('    %r : %d' % (k, v))
# offset == mdisp ?
off_eq = sum(1 for c in nz_cols if rd32(c+4) == COLS[c]['mdisp'])
P_('  nonzero COL offset==mdisp: %d/%d' % (off_eq, len(nz_cols)))
CHK('G4 all nonzero COL sig==0, cdOffset==0',
    all(rd32(c)==0 and rd32(c+8)==0 for c in nz_cols), True)
CHK('G4 all main COL triplets (0,0,0)',
    all(rd32(c)==0 and rd32(c+4)==0 and rd32(c+8)==0 for c in main_cols), True)
# pClassDescriptor of nonzero COL == host class main CHD
hostmain_chd = {td: P[td]['chd'] for td in P}
same_chd = sum(1 for c in nz_cols if rd32(c+0x10) == hostmain_chd.get(COLS[c]['td']))
CHK('G4 nonzero COL pClassDescriptor == host main CHD', (same_chd, len(nz_cols)), (260, 260))

# ---- Group 5: pTypeDescriptor classification of 260 nonzero COLs --------
P_('\n--- G5 pTypeDescriptor split of 260 nonzero COLs ---')
cls_owner = []   # pTD is itself a class with own CHD/BCA
ifc_owner = []   # pTD is a no-unit interface type
for c in nz_cols:
    td = COLS[c]['td']
    b = bcds(COLS[c])
    cand = pick(b, COLS[c]['mdisp'])
    if len(cand) != 1:
        P_('    WARN: col %#x host %s off %d pick len %d' % (c, nm(td), COLS[c]['mdisp'], len(cand)))
        continue
    ptd = cand[0]['td']
    (cls_owner if ptd in P else ifc_owner).append((c, td, ptd))
P_('  class-owned (pTD has own CHD/BCA): %d' % len(cls_owner))
P_('  interface-owned (no-unit iface): %d' % len(ifc_owner))
CHK('G5 split 159/101', (len(cls_owner), len(ifc_owner)), (159, 101))
# For 159 class-owned: compare (a) CHD, (b) vtable address, (c) slot count
def vt_len(v):
    # vtable has its COL pointer at v-4, slots run until next dword whose v-4 is not a COL;
    # use m3_layout.runlen if available, else derive via VTS-derived slot counting.
    try:
        return g_runlen(v)
    except Exception:
        return None
# recover runlen from the m3_layout exec globals via re-import trick
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g2 = {'__name__': 'x2'}; exec(src, g2)
runlen = g2['runlen']
def vlen(v):
    return runlen(v)
a_eq = b_eq = c_eq = 0
a_fail = []; b_fail = []; c_fail = []
for c, X, T in cls_owner:
    off = COLS[c]['mdisp']
    # (a) CHD comparison
    chd_x = rd32(c + 0x10)
    chd_t = rd32(P[T]['self_col'] + 0x10)
    if chd_x == chd_t: a_eq += 1
    else: a_fail.append((nm(X), nm(T), off))
    # (b) vtable address comparison
    vX = VTS.get(c, [None])[0] if VTS.get(c) else None
    vT = VTS.get(P[T]['self_col'], [None])[0] if VTS.get(P[T]['self_col']) else None
    if vX is not None and vX == vT: b_eq += 1
    else: b_fail.append((nm(X), nm(T), off, vX, vT))
    # (c) vtable slot count comparison
    lx = vlen(vX) if vX else None
    lt = vlen(vT) if vT else None
    if lx is not None and lx == lt: c_eq += 1
    else: c_fail.append((nm(X), nm(T), off, lx, lt))
P_('  (a) CHD same: %d/%d' % (a_eq, len(cls_owner)))
P_('  (b) vtable address same: %d/%d' % (b_eq, len(cls_owner)))
P_('  (c) slot count same: %d/%d' % (c_eq, len(cls_owner)))
if b_fail: P_('  (b) failures sample: %r' % b_fail[:6])
if c_fail: P_('  (c) failures sample: %r' % c_fail[:6])
P_('  (a) failure sample: %r' % a_fail[:6])
# Lead expected (b) all same (159), but measured 0/159. Each host emits its OWN vtable
# copy at the subobject offset; the vfptr is NOT the same address as T's primary vtable.
# STATUS_BOARD.md:200 independently states address identity cannot establish the relation,
# and that slot-count (channel (c)) is the valid evidence. Report the measured truth.
CHK('G5 (b) vtable address all same (lead expected 159)', b_eq, 159)
CHK('G5 (c) slot count all same', c_eq, 159)
# report (a) honestly (no '-- expected' verdict given by lead for (a))

# ---- Group 6: occurrence count of 5 NEG and 8 IFACE as COL pTD ---------
P_('\n--- G6 COL pTypeDescriptor occurrence census ---')
col_td_count = collections.Counter(cv['td'] for cv in COLS.values())
P_('  NEG5 as COL pTypeDescriptor:')
for t in NEG5:
    P_('    %-56s = %d' % (nm(t), col_td_count[t]))
CHK('G6 NEG5 all zero as COL pTD', all(col_td_count[t] == 0 for t in NEG5), True)
P_('  LOC8 as COL pTypeDescriptor:')
for t in LOC8:
    P_('    %-56s = %d' % (nm(t), col_td_count[t]))
CHK('G6 LOC8 all zero as COL pTD', all(col_td_count[t] == 0 for t in LOC8), True)
# verification explanation: these types are never COL hosts (no mdisp=0 COL / no own CHD),
# only appear as a BCD record's pTD inside a host's BCA at nonzero offset (LOC), so they
# cannot be the pTypeDescriptor field of any COL. Cross-check: their td not in set(COLofTD).
P_('  verification: NEG5/LOC8 td in COLofTD keys (should be none): %r' %
   [nm(t) for t in NEG5+LOC8 if t in set(cv['td'] for cv in COLS.values())])
P_('  verification: NEG5/LOC8 appear as BCA pTD record count (nonzero => they are LOC-only):')
for t in NEG5+LOC8:
    c = sum(1 for r in ALL_RECS if r['ptd'] == t)
    P_('    %-56s recs=%d' % (nm(t), c))

# ---- Group 7: symbols.json vfunc_count / vtable_va ----------------------
P_('\n--- G7 symbols.json 988 census ---')
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
classes = sym['classes']
CHK('G7 symbols.classes count', len(classes), 988)
missing_sym_names = set(missing_by_name)
def sym_norm(name):
    """mangled '.?AVFoo@@' / '.?AUFoo@@' -> symbol key 'Foo' (RTTI decoration stripped once)."""
    if name.startswith('.?AV') or name.startswith('.?AU'):
        name = name[4:]
    if name.endswith('@@'):
        name = name[:-2]
    return name
norm_to_missing = {sym_norm(n): n for n in missing_by_name}
rows = []
for name, v in classes.items():
    if name in norm_to_missing:
        rows.append((name, v.get('vfunc_count'), v.get('vtable_va')))
vf_hist = collections.Counter(r[1] for r in rows)
vt_none = sum(1 for r in rows if r[2] is None)
P_('  34-type rows matched in symbols.json (after name normalization): %d' % len(rows))
P_('  vfunc_count histogram: %r' % dict(vf_hist))
P_('  vtable_va None count: %d' % vt_none)
CHK('G7 34-types vfunc_count all 0', set(vf_hist) == {0}, True)
CHK('G7 34-types vtable_va all None', vt_none, 34)
all_zero = set(n for n, v in classes.items() if v.get('vfunc_count') == 0)
all_none = set(n for n, v in classes.items() if v.get('vtable_va') is None)
CHK('G7 whole-988 vfunc_count==0 count', len(all_zero), 34)
CHK('G7 whole-988 vtable_va None count', len(all_none), 34)
CHK('G7 the two sets equal', all_zero == all_none, True)

# ---- final verdict summary ---------------------------------------------
npass = sum(1 for _, ok, _, _ in RES if ok)
nfail = len(RES) - npass
P_('\n=== E1 RESULT ===')
for name, ok, mine, claimed in RES:
    P_('  %s %s mine=%r claimed=%r' % ('PASS' if ok else 'DIFF', name, mine, claimed))
P_('E1 RESULT: %d PASS / %d DIFF' % (npass, nfail))
P_('E1 key numbers: pos=%d withCOL=%d colWithoutBCA=%d | 34types V/U NEG=%s LOC=%s REST=%s | '
   'nzrecs=%d nzpos=%d nzHasCol=%d nzNoCol=%d | nzCOL=%d mainCOL=%d | '
   'split=%d/%d (a)=%d (b)=%d (c)=%d | symbols 34rows=%d' %
   (pos_total, pos_with_col, len(col_without_bca),
    (cNEG['V'],cNEG['U']), (cLOC['V'],cLOC['U']), (cREST['V'],cREST['U']),
    len(nz), len(set(nzpos)), hascol, nocol, len(nz_cols), len(main_cols),
    len(cls_owner), len(ifc_owner), a_eq, b_eq, c_eq, len(rows)))

with open('/home/t628/projects/ra2-campaign-forge/_r247_r17/e1/e1_r247_out.txt', 'w') as f:
    f.write('\n'.join(OUT) + '\n')
