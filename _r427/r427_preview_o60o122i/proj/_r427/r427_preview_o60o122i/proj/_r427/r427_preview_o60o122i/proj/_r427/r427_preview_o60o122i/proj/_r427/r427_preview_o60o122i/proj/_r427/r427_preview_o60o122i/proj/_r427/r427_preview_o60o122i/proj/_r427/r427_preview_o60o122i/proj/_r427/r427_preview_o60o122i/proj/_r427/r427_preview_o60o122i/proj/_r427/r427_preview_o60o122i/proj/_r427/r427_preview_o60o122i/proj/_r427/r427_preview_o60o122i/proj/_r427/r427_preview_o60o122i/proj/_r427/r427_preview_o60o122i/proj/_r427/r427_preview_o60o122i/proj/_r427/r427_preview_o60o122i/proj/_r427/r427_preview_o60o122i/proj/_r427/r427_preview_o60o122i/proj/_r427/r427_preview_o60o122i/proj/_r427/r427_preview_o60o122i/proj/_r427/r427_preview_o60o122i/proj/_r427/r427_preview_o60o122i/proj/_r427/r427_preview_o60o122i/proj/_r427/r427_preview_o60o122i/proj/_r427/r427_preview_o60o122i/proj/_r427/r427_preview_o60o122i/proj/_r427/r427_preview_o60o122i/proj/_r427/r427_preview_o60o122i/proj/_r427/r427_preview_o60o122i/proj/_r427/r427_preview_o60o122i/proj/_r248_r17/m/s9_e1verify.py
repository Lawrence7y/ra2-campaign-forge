"""R248 s9 (main): independent recompute of the E1 numbers that matter (NOT trusting E1 prose).
Only checks the arithmetic that is derivable from stores.json + R244 parse; the function-boundary
and H-rule parts are re-derived here too but with my own minimal implementation."""
import sys, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
st=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
S=st['stores']
print('stores entries %d ; ninst %d'%(len(S),st['ninst']))
A=[s for s in S if s[4]==4 and s[2]==0]
B=[s for s in S if s[4]==0 and s[2]!=0]
other=[s for s in S if s not in A and s not in B]
print('A(col_off=4,disp=0) %d ; B(col_off=0,disp!=0) %d ; neither %d'%(len(A),len(B),len(other)))
print('B col_off hist',collections.Counter(s[4] for s in B).topdown if False else collections.Counter(s[4] for s in B))
print('B disp top',collections.Counter(s[2] for s in B).most_common(6))
print('neither: col_off hist',collections.Counter(s[4] for s in other).most_common(6),'disp hist',collections.Counter(s[2] for s in other).most_common(6))
# class/td of B stores
print('B distinct member td %d ; sites %d'%(len({s[3] for s in B}),len(B)))
# does B's (td,disp) exist for hosts? -- membership test against host BCA
hosts=[p for p in P]
mem=0
for s in B:
    td,disp=s[3],s[2]
    for h in hosts:
        if any(r['ptd']==td and (r['mdisp'] or 0)==disp for r in P[h]['recs']): mem+=1; break
print('B stores whose (class,disp) appears in ANY host BCA: %d/%d'%(mem,len(B)))
e1=json.load(open('/home/t628/projects/ra2-campaign-forge/_r248_r17/e1/embed.json'))
def dig(o,k,pre=''):
    if isinstance(o,dict):
        for kk,vv in o.items():
            yield from dig(vv,k,pre+'/'+kk)
print('E1 json top keys:',list(e1)[:14])
