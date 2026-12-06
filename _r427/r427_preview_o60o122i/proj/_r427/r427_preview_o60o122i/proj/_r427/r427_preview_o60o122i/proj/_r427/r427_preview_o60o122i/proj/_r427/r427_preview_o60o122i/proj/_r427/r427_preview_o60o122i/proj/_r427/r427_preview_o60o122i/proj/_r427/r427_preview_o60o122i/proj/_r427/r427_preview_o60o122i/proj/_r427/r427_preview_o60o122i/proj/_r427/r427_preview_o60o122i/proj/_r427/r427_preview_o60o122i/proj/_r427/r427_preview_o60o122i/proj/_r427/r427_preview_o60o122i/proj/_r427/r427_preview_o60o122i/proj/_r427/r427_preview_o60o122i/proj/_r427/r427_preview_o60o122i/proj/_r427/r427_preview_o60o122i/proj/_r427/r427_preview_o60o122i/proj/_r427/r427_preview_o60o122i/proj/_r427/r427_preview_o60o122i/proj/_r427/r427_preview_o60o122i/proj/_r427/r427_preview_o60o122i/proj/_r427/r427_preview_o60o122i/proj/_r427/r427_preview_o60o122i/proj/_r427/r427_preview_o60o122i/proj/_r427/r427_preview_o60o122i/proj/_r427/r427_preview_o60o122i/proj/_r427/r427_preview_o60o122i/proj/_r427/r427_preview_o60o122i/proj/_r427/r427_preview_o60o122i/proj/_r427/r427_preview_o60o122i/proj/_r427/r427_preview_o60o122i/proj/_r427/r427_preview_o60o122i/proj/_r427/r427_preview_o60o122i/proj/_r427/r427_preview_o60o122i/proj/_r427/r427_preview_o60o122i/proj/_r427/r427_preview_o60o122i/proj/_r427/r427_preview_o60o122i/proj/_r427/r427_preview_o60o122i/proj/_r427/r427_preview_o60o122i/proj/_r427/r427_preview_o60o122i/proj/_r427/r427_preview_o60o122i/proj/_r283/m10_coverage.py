#!/usr/bin/env python3
# R283 main m10: three measurements that follow from m9.
#  M1 BCD->COL coverage: for every (derived class, BCD entry name N at mdisp M) check whether the
#     derived class owns a COL at mdisp M. R280 law C proved COL set subset of BCD set; here we
#     measure the REVERSE gap (BCD declares a base subobject with no vtable at that offset).
#     Reported per mdisp value and per (derived class, base name) pair.
#  M2 which classes declare the 1728 (0x6c0) view, and how many COLs at 0x6c0 exist.
#  M3 which three classes declare 0x5518 and what their COL situation is.
# Controls: POS = the 12 known mdisp 240/248 declarations must all show as gaps (R281 E);
#           NEG = recompute with mdisp+4 must give a much larger gap count (sanity that the
#                 comparison is not trivially always-true).
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span

TB,TVS=0x401000,0x3df38d
def in_text(v): return v is not None and TB<=v<TB+TVS
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x13,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
# class -> set of mdisp with a COL
CLS_COL=collections.defaultdict(set)
for va,m,nm,chd in COLS: CLS_COL[nm].add(m)
CHD_OF={}
for va,m,nm,chd in COLS:
    if chd is not None: CHD_OF.setdefault(chd,nm)
print('== census == COL=%d  classes_with_COL=%d  unique_CHD=%d'%(len(COLS),len(CLS_COL),len(CHD_OF)))

def chd_entries(chd):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): return []
    out=[]
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: break
        out.append((tdn(dw(p)), dw(p+8)))
    return out

# ---------- M1
gap=collections.Counter(); gap_pairs=[]; covered=collections.Counter()
total=0
for chd,derived in sorted(CHD_OF.items(), key=lambda kv: kv[1] or ''):
    if derived is None: continue
    have=CLS_COL.get(derived,set())
    for base,m in chd_entries(chd):
        total+=1
        if m in have: covered[m]+=1
        else:
            gap[m]+=1
            gap_pairs.append((derived,base,m))
print('\n== M1 BCD->COL coverage ==')
print('BCD entries examined=%d  covered=%d  gap=%d  rate=%.2f%%' %
      (total, total-sum(gap.values()), sum(gap.values()), 100.0*(total-sum(gap.values()))/total))
print('gap by mdisp: %s' % [(hex(m),c) for m,c in sorted(gap.items()) if m is not None])
print('covered by mdisp: %s' % [(hex(m),c) for m,c in sorted(covered.items()) if m is not None])
print('distinct (derived, base, m) gap pairs=%d' % len(gap_pairs))
print('sample gaps (first 20):')
for x in gap_pairs[:20]: print('   %-34s <- %-34s @0x%x' % (x[0], x[1], x[2]))

print('\n== M1 POSITIVE CONTROL: mdisp 240/248 must all be gaps (R281 measured 12) ==')
pos=[x for x in gap_pairs if x[2] in (240,248)]
print('gaps with mdisp in {240,248}: %d -> %s' % (len(pos), [(a,b) for a,b,_ in pos]))

print('\n== M1 NEGATIVE CONTROL: compare mdisp+4 instead ==')
gap2=0; tot2=0
for chd,derived in CHD_OF.items():
    if derived is None: continue
    have={m+4 for m in CLS_COL.get(derived,set())}
    for base,m in chd_entries(chd):
        tot2+=1
        if m not in have: gap2+=1
print('with +4 shift: gap=%d / %d  (must be much larger; direct gap=%d)' % (gap2,tot2,sum(gap.values())))

# ---------- M2 / M3
print('\n== M2 the 1728 (0x6c0) view ==')
print('COLs at mdisp 0x6c0: %d -> %s' % (sum(1 for c in COLS if c[1]==1728), [(hex(c[0]),c[2]) for c in COLS if c[1]==1728]))
decl=[(d,b) for d,b,m in gap_pairs if m==1728]+[(d,b) for d,b,m in
      ((d,b,m) for chd,d in CHD_OF.items() if d for b,m in chd_entries(chd)) if m==1728]
print('classes declaring 0x6c0 in BCD: %s' % sorted({d for d,b in decl}))

print('\n== M3 the 0x5518 view ==')
print('COLs at mdisp 0x5518: %d' % sum(1 for c in COLS if c[1]==0x5518))
decl3=sorted({(d,b) for chd,d in CHD_OF.items() if d for b,m in chd_entries(chd) if m==0x5518})
print('declarations: %s' % decl3)
for d,b in decl3:
    print('   derived %-20s base %-20s derived COL mdisps=%s' % (d,b,sorted(CLS_COL.get(d,set()))))
