"""R247 m3: byte-level COL identity for the 101 interface subobject locators (OWN) vs the 954
primary locators, and the NEG uniqueness check.  Answers: what CHD does an interface COL carry?"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
OWN={t for t in set() }
LOCOF={}
for p,c in COLS.items():
    h=bcds(c)
    for v in VTS.get(p,[]):
        cand=pick(h,c['mdisp'])
        if len(cand)==1: LOCOF.setdefault((c['td'],dd(c['mdisp'])),cand[0]['td'])
OWN={t for t in set(LOCOF.values()) if t not in CLASS}
print('OWN types: %d ; NEG: %d'%(len(OWN),len(NEG)))
# --- COL field dump helper: COL layout x86: sig@0, offset@4, cdOffset@8, pTD@0xc, pCHD@0x10
def colf(p):
    return dict(sig=rd32(p),off=dd(rd32(p+4)),cd=dd(rd32(p+8)),td=rd32(p+0xc),chd=rd32(p+0x10))
# 1) primary COL of each class and the OWN col at the interface offset
pr=collections.Counter(); own=collections.Counter()
prchd=collections.Counter(); ownchd=collections.Counter()
ownchd_eq_host=0; ownchd_shared=collections.defaultdict(set)
for X in P:
    zc=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==0]
    for p in zc:
        f=colf(p); pr[(f['sig'],f['off'],f['cd'])]+=1; prchd[f['chd']]+=1
for (X,m),t in LOCOF.items():
    if m==0: continue
    ps=[p for p in P[X]['cols'] if dd(COLS[p]['mdisp'])==m]
    if len(ps)!=1: continue
    f=colf(ps[0])
    own[(f['sig'],f['off'],f['cd'])]+=1
    ownchd[f['chd']==P[X]['chd']]+=1
    ownchd_shared[t].add(f['chd'])
print('A1 primary COL (sig,offset,cdOffset) hist: %s'%dict(pr))
print('A2 OWN   COL (sig,offset,cdOffset) hist: %s'%dict(own))
ck('A3 all 954 primary COLs have (0,0,0)', set(pr)=={(0,0,0)}, str(dict(pr)))
ck('A4 all 101 OWN COLs have (0,0,0)', set(own)=={(0,0,0)}, str(dict(own)))
print('A5 OWN COL chd == host primary CHD: %s'%dict(ownchd))
ck('A6 every OWN COL reuses the HOST class hierarchy descriptor', set(ownchd)=={True},
   str(dict(ownchd)))
print('A7 distinct CHD per OWN interface type (how many hosts share): %s'
      % sorted(((nm(t)[:28],len(s)) for t,s in ownchd_shared.items()), key=lambda z:-z[1]))
print('A8 distinct primary CHD count: %d ; distinct OWN chd count: %d ; overlap: %d'
      %(len(prchd), len(set().union(*ownchd_shared.values())) if ownchd_shared else 0,
        len(set(prchd)&set().union(*ownchd_shared.values())) if ownchd_shared else 0))
# 2) NEG: any COL in the whole image with pTD == NEG type?
allcol_td=collections.Counter(c['td'] for c in COLS.values())
print('B1 total COLs: %d ; distinct pTD: %d'%(len(COLS),len(allcol_td)))
for t in sorted(NEG, key=lambda z:nm(z)):
    print('   NEG %-40s COLs with this pTD: %d'%(nm(t)[:40], allcol_td.get(t,0)))
ck('B2 all 5 forced-negative types have ZERO COL anywhere', all(allcol_td.get(t,0)==0 for t in NEG),
   str({nm(t)[:20]:allcol_td.get(t,0) for t in NEG}))
for t in sorted(OWN, key=lambda z:nm(z)):
    print('   OWN %-40s COLs with this pTD: %d'%(nm(t)[:40], allcol_td.get(t,0)))
ck('B3 all 8 OWN types have >=1 COL', all(allcol_td.get(t,0)>0 for t in OWN))
# 3) NEG record uniqueness per (host,offset)
negrec=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in NEG: negrec[(X,dd(r['mdisp']))].append(r['ptd'])
print('B4 NEG records %d over %d distinct (host,offset)'%(sum(len(v) for v in negrec.values()),len(negrec)))
multi={k:v for k,v in negrec.items() if len(v)>1}
print('B5 positions carrying 2+ NEG records: %d -> %s'%(len(multi),
      [(P[X]['name'],m,[nm(t)[:24] for t in v]) for (X,m),v in list(multi.items())[:6]]))
ck('B6 every multi-NEG position is an ATL pair (CComObjectRootEx + CComObjectRootBase)',
   all(set(v)=={0x84a860,0x84a838} for v in multi.values()) if multi else True,
   '%d positions'%len(multi))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
