"""R247 m17: THE question the whole round reduces to --
  Let L = { positions (X,m) : the host X has a COL with offset m }   (1214 observed)
  Let G = L's complement inside the host's BCA position set             (21 observed)
 What is the SDD (single decisive discriminant) of G, stated over facts INDEPENDENT of L?
 Tests each candidate over all 1235 positions with counts, plus a permutation control:
   D1 all records at the position have ncont == 0
   D2 no record at the position has ncont >= 1
   D3 some record at the position has ncont == 0 AND that record is not the last BCA slot
   D4 the position's records are all no-own-unit types
   D5 the position's records all have attr == 0
   D6 the position's records all have ncont == 0 AND all attr == 0
   D7 position index: the BCA slots at that position are the trailing ones
 Also: the 5 NEG types' TD dword occurrences vs their BCD occurrences (are they ever pointed to
 other than by BCD.pTD?)"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
L={k for k in pos if k[1] in colof[k[0]]}
G=set(pos)-L
print('U0 |pos|=%d |L|=%d |G|=%d'%(len(pos),len(L),len(G)))
def ev(name, pred):
    s={k for k in pos if pred(k,pos[k])}
    print('%-58s |S|=%4d  miss=%3d  fp=%3d'%(name,len(s),len(L-s),len(s-L)))
    return s
ev('D1 every record at the position has ncont==0', lambda k,v: all(r['ncont']==0 for r in v))
ev('D2 no record has ncont>=1', lambda k,v: not any(r['ncont']>=1 for r in v))
ev('D3 a ncont==0 record sits before the last BCA slot', lambda k,v: any(r['ncont']==0 and r['i']<len(pos[k])-1 for r in v))
ev('D4 all records are no-own-unit types', lambda k,v: all(r['ptd'] not in CLASS for r in v))
ev('D5 all records have attr==0', lambda k,v: all((r['attr'] or 0)==0 for r in v))
s=ev('D6 ncont==0 for all AND attr==0 for all', lambda k,v: all(r['ncont']==0 and (r['attr'] or 0)==0 for r in v))
ck('U1 D6 alone does NOT reproduce the gaps (recorded as failed candidate)', s!=G, 'diff=%d'%len(s^G))
ev('D7 (not all no-unit) OR (2+ records)  -- i.e. gap iff all no-unit and exactly 1 record',
   lambda k,v: (len(v)==1 and all(r['ptd'] not in CLASS for r in v)))
s8=ev('D8 gap iff: all records are no-unit types AND no IUnknown record',
      lambda k,v: all(r['ptd'] not in CLASS for r in v) and not any(r['ptd']==0x816b70 for r in v))
ck('U2 D8 reproduces the 21 gaps exactly', s8==G, 'diff=%d'%len(s8^G))
s9=ev('D9 gap iff: no record at the position is a class AND at most 1 record',
      lambda k,v: (not any(r['ptd'] in CLASS for r in v)) and len(v)<=1)
ck('U3 D9 also reproduces the 21 gaps', s9==G, 'diff=%d'%len(s9^G))
# controls: relax one conjunct
ev('D6- (ncont==0 only)', lambda k,v: all(r['ncont']==0 for r in v))
ev('D6+ (ncont==0 and attr==0 and not-class)', lambda k,v: all(r['ncont']==0 and (r['attr'] or 0)==0 for r in v) and all(r['ptd'] not in CLASS for r in v))
# ---- 5 NEG types: TD dword occurrences vs BCD occurrences
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
import lib as L2
d=L2.DATA
for t in sorted(NEG,key=lambda z:nm(z)):
    pat=t.to_bytes(4,'little'); occ=[]; i=0
    while True:
        i=d.find(pat,i)
        if i<0: break
        occ.append(hex(i)); i+=1
    bcds=[r['rec']-L2.IMAGEBASE for X in P for r in P[X]['recs'] if r['ptd']==t]
    # a BCD stores pTD at offset 0 -> occurrence == BCD address
    print('V0 %-42s TD=%08x dword-occ %d at %s ; BCD file-offsets %s'
          %(nm(t)[:42],t,len(occ),occ[:5],[hex(b) for b in bcds[:5]]))
    so=set(int(x,16) for x in occ)
    ck('V1 %s: the set of dword occurrences equals the set of BCD pTD fields (no other pointer)'
       %nm(t)[:24], so==set(bcds), '%d distinct occ / %d distinct bcd'%(len(so),len(set(bcds))))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))
