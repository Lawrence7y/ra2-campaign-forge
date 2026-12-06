import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def Q(*a): print(' '.join(str(x) for x in a))
colof=collections.defaultdict(set)
for p,c in COLS.items(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
obs={k for k in pos if k[1] in colof[k[0]]}
def tg(k):
    c=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    if len(c)>1:
        top=max(r['ncont'] for r in c); c=[r for r in c if r['ncont']==top]
    return c[0]['ptd'] if len(c)==1 else None
TGT={k:tg(k) for k in pos}
m0=[k for k in pos if k[1]==0]
Q('Z1 m=0 positions=%d ; target==host: %d ; unresolved: %d'
  % (len(m0),sum(1 for k in m0 if TGT[k]==k[0]),sum(1 for k in m0 if TGT[k] is None)))
Q('Z2 m=0 positions that HAVE a COL: %d/%d ;; nonzero positions with COL: %d'
  % (sum(1 for k in m0 if k in obs),len(m0),sum(1 for k in obs if k[1]!=0)))
Q('Z3 so the C8 rule on m=0 is self-referential: P is built FROM COLofTD, and TGT[(X,0)]==X for %d/%d'
  % (sum(1 for k in m0 if TGT[k]==k[0]),len(m0)))
# vtable distinctness detail
cnt=collections.Counter()
for p in COLS: cnt[len(VTS.get(p,[]))]+=1
Q('Z4 vtables per COL histogram: %s ;; distinct addrs=%d total=%d' % (dict(cnt),len({v for p in COLS for v in VTS.get(p,[])}),sum(len(v) for v in VTS.values())))
# NEG exclusivity at position level: any non-NEG record at NEG positions?
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
np={(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if r['ptd'] in NEG}
Q('Z5 NEG positions=%d ; records at them=%d ; all NEG: %s ; non-NEG records there: %s'
  % (len(np),sum(len(pos[k]) for k in np),all(r['ptd'] in NEG for k in np for r in pos[k]),
     [(nm(X)[:18],m,nm(r['ptd'])[:18]) for k in np for r in pos[k] if r['ptd'] not in NEG][:4]))
Q('Z6 the 5 types appear as pTD ONLY inside these positions: elsewhere in any BCA? %s'
  % ({(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if r['ptd'] in NEG}==np))
# are the 5 exclusive positions also the ONLY reason those hosts lack a COL there?
Q('Z7 hosts of the NEG positions and their COL offsets: %s'
  % [(nm(X)[:20],[dd(COLS[p]['mdisp']) for p in P[X]['cols']]) for X,_ in list(np)[:4]])
# C2: independent check whether "emits vfptr" can be decided without COL (scan for TD written into .text? no disasm)
# use symbols.json vfunc_count for the whole image as the emission proxy
import json
S=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
SYM={int(v['type_descriptor_va'],16):v for v in S.values()}
k=[t for t in SYM if SYM[t]['kind']=='V']; u=[t for t in SYM if SYM[t]['kind']=='U']
Q('Z8 symbols.json: V=%d emit=%d (%.4f) ;; U=%d emit=%d (%.4f)'
  % (len(k),sum(1 for t in k if SYM[t].get('vtable_va')),sum(1 for t in k if SYM[t].get('vtable_va'))/len(k),
     len(u),sum(1 for t in u if SYM[t].get('vtable_va')),sum(1 for t in u if SYM[t].get('vtable_va'))/len(u)))
Q('Z9 symbols.json is itself COL-derived (col_va/vtable_va absent iff no COL) -> kind->emit % is NOT independent evidence of emission')
