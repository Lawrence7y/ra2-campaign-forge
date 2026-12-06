"""R248 s5 (main): the offsets that exist ONLY in BCD.mdisp and never as a COL offset, i.e.
{172,176,240,248}.  Characterise the hosts/classes and test the one candidate mechanism:
"the class is embedded at that offset in that host, and the class has no COL of its own, so the
offset never appears in any COL".  Controls: the same records' classes' vtable presence, and a
random-offset control on the same host set."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,'|',e)
def parse_sub(recs):
    n=len(recs); par=[None]*n
    def go(i):
        k=recs[i]['ncont'] or 0; j=i+1
        while j<=i+k:
            par[j]=i; j=go(j)
        return j
    return par if go(0)==n else None
PAR={td:parse_sub(P[td]['recs']) for td in P}
COLoff={v['mdisp'] or 0 for v in COLS.values()}
ALL=sorted({(r['mdisp'] or 0) for td in P for r in P[td]['recs']})
ODD=[m for m in ALL if m and m not in COLoff]
print('BCD-only offsets:',ODD,'; COL offset set:',sorted(COLoff))
recs=[(td,i,r) for td in P for i,r in enumerate(P[td]['recs']) if (r['mdisp'] or 0) in ODD]
print('records at those offsets: %d ; hosts %d ; classes %d'%(len(recs),len({t for t,_,_ in recs}),len({r['ptd'] for _,_,r in recs})))
for td,i,r in recs:
    p=PAR[td][i]
    print('   host %-34s node%d depth%d class %-26s off=%d ncont=%d pdisp=%s vd=%s attr=%d hasCOL=%s parentOff=%s'
          %(P[td]['name'][:34],i,0 if p is None else 1+(0 if PAR[td][p] is None else 1),nm(r['ptd'])[:26],
            r['mdisp'],r['ncont'],dd(r['pdisp']),dd(rd32(r['rec']+0x10)),r['attr'],
            r['ptd'] in COLofTD, (P[td]['recs'][p]['mdisp'] if p is not None else None)))
vts=collections.defaultdict(list)
for c,vl in VTS.items(): vts[COLS[c]['td']].extend(vl)
print('of those classes, how many have own COL: %d/%d ; own vtable: %d/%d'
      %(sum(1 for _,_,r in recs if r['ptd'] in COLofTD),len(recs),
        sum(1 for _,_,r in recs if r['ptd'] in vts),len(recs)))
# control: pick a class WITHOUT COL from the same hosts, offset random from COLoff
noCol=[(td,i,r) for td in P for i,r in enumerate(P[td]['recs']) if r['ptd'] and r['ptd'] not in COLofTD]
print('ALL no-COL-class records in whole corpus: %d'%len(noCol))
print('  their offsets:',sorted(collections.Counter(r['mdisp'] or 0 for _,_,r in noCol).items()))
# how many records total whose class has no COL
ck('C1 the 4 BCD-only offsets all belong to classes with no COL of their own',
   all(r['ptd'] not in COLofTD for _,_,r in recs),'%d records'%len(recs))
# but is that sufficient?  count no-COL records whose offset IS a COL offset (would refute sufficiency)
suff=[(P[td]['name'],nm(r['ptd']),r['mdisp']) for td,i,r in noCol if (r['mdisp'] or 0) in COLoff]
print('no-COL-class records whose offset is nonetheless a COL offset: %d ; sample %s'%(len(suff),suff[:6]))
ck('C2 (sufficiency) "no COL for the class" does NOT explain the 4 offsets alone',len(suff)>0,'%d counterexamples'%len(suff))
print('SUMMARY %d checks / %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))
