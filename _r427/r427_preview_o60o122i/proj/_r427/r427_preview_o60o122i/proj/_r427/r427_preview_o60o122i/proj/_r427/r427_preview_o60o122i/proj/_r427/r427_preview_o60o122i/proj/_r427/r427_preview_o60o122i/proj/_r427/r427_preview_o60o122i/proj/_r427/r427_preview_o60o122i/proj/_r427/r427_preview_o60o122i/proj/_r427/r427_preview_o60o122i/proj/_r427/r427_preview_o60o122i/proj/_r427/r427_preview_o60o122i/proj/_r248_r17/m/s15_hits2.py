"""R248 s15: pin down exactly which (member class, disp, host) the 4 M1 hits are."""
import sys, json, collections, pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
from bisect import bisect_right
B=pickle.load(open('/home/t628/projects/ra2-campaign-forge/_r248_r17/m/bounds.pkl','rb'))
def fno(a):
    i=bisect_right(B,a)-1; return B[i] if i>=0 else None
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))['stores']
byfun=collections.defaultdict(list)
for s in S: byfun[fno(s[0])].append(s)
bg=[s for s in S if s[4]==0 and s[2]!=0]
for s in bg:
    site,reg,disp,td,coff=s; f=fno(site)
    hosts=[q for q in byfun[f] if q[1]==reg and q[2]==0 and q[4]==0]
    if not hosts: continue
    H=hosts[0][3]
    if H not in P: continue
    if any(r['ptd']==td and (r['mdisp'] or 0)==disp for r in P[H]['recs']):
        print('HIT site=%x reg=%s disp=%d member=%s(%x) host=%s(%x) host_primary_site=%x'
              %(site,reg,disp,nm(td),td,nm(H),H,hosts[0][0]))
