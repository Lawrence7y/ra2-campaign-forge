"""R248 s12: identify the 4 M1 hits precisely and test whether they are chance (permutation)."""
import sys, json, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))['stores']
bg=[s for s in S if s[4]==0 and s[2]!=0]
hits=[s for s in bg if s[3]==0x8177c8]
print('member class of hits:',nm(0x8177c8),'hosts',{hex(s[3]) for s in hits})
for s in hits: print('   site %x disp %d class %s'%(s[0],s[2],nm(s[3])))
for H in (0x8177c8,):
    print('host BCA recs:',[(r['i'],nm(r['ptd'])[:34],r['mdisp']) for r in P[H]['recs']] if H in P else 'noCHD')
# permutation on the SAME 142 population using the real E1 H set
# (recompute H set quickly from s11 logic is expensive; use the 4/142 rate against permutation of disp
# within the B group)
random.seed(3)
disps=[s[2] for s in bg]
alltd={s[3] for s in bg}
r=[]
for _ in range(20000):
    p=disps[:]; random.shuffle(p)
    c=0
    for s,d in zip(bg,p):
        if s[3]==0x8177c8 and d in {8,12}: c+=1
    r.append(c)
r.sort()
print('permutation: real 4 ; max %d ; p = %.4f'%(r[-1], sum(1 for x in r if x>=4)/len(r)))
