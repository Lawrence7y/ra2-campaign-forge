"""R247-A1: are BCD records shared across hosts? reconcile record count vs dword occurrence count."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def Q(*a): print(' '.join(str(x) for x in a))
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
Q('names of the 5 NEG TDs: %s' % [(hex(t),nm(t)) for t in sorted(NEG)])
recs=[(X,r) for X in P for r in P[X]['recs'] if r['ptd'] in NEG]
Q('NEG records=%d distinct BCD record addresses=%d' % (len(recs),len({r['rec'] for _,r in recs})))
byrec=collections.defaultdict(list)
for X,r in recs: byrec[r['rec']].append((nm(X)[:20],dd(r['mdisp']),hex(r['ptd'])))
for k,v in sorted(byrec.items()):
    Q('   rec=%s ptd=%s ncont=%d mdisp=%d  referenced by %d hosts: %s'
      % (hex(k),nm(v[0][2] and int(v[0][2],16))[:22],rd32(k+4),dd(rd32(k+8)),len(v),v))
D=lib.DATA
for t in sorted(NEG):
    pat=t.to_bytes(4,'little'); hits=[]; i=0
    while True:
        i=D.find(pat,i)
        if i<0: break
        hits.append(i); i+=1
    Q('   dword scan %-30s -> %d occurrences' % (nm(t),len(hits)))
# all records: distinct rec pointers vs records
allr=[r for X in P for r in P[X]['recs'] if r['ptd']]
Q('ALL records=%d distinct BCD addresses=%d ;; ratio %.3f' % (len(allr),len({r['rec'] for r in allr}),len(allr)/len({r['rec'] for r in allr})))
# offset-4 records: distinct?
o4=[(X,r) for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])==4]
Q('m=4 records=%d distinct BCD=%d ;; m=8 %d/%d ;; m=0 %d/%d'
  % (len(o4),len({r['rec'] for _,r in o4}),
     sum(1 for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])==8),
     len({r['rec'] for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])==8}),
     sum(1 for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])==0),
     len({r['rec'] for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])==0})))
# re-derive C3 numbers with de-duplicated records
cls=set(P)
rn=[(X,dd(r['mdisp']),r) for X in P for r in P[X]['recs'] if r['ptd'] and dd(r['mdisp'])!=0 and r['ptd'] not in cls]
Q('C3 raw=228 -> %d ; distinct rec addrs=%d ;; positions=%d' % (len(rn),len({r['rec'] for _,_,r in rn}),len({(X,m) for X,m,_ in rn})))
