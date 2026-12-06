"""R250 m15 (main): pin down WHERE the auditor's 883/2007 = 44.00% comes from.
Hypothesis: it is 'D != 0' over ALL single-base install sites (4272 - 2265 = 2007),
which mixes 1061 STACK-register sites (in-claim rate 9.2%) into the object-register set.
If so the auditor's own 'honest statistic' is polluted by the confound it correctly
identified elsewhere (stack temporaries are not class objects)."""
import sys, collections, json, random
R250='/home/t628/projects/ra2-campaign-forge'
exec(open(R250+'/_r250_r17/m/m14_auditverify.py').read().split("print('V0 instr")[0])
claim={k:v for k,v in claim.items()}
OBJ=('esi','edi','eax','ebx','ecx','edx'); STK=('esp','ebp')
allsub=[s for s in stores if s[2][0]=='reg']
def hit(sub,cd): return sum(1 for s in sub if s[2][2] in cd[s[1]])
print('all single-base install sites %d ; D==0 %d ; D!=0 %d'
      %(len(allsub),sum(1 for s in allsub if s[2][2]==0),sum(1 for s in allsub if s[2][2]!=0)))
for lbl,sub in (('ALL   ',allsub),
                ('OBJ   ',[s for s in allsub if s[2][1] in OBJ]),
                ('STACK ',[s for s in allsub if s[2][1] in STK])):
    nz=[s for s in sub if s[2][2]!=0]
    print('  %s n=%4d  D!=0 n=%4d  in-claim %4d = %5.2f%%'%(lbl,len(sub),len(nz),hit(nz,claim),100.0*hit(nz,claim)/max(1,len(nz))))
nz_all=[s for s in allsub if s[2][2]!=0]
print('\nAUDITOR reconstruction test: ALL-site D!=0 denominator 2007 ?',len(nz_all)==2007)
print('  in-claim on that set: %d = %.2f%%   (auditor said 883 = 44.00%%)'%(hit(nz_all,claim),100.0*hit(nz_all,claim)/len(nz_all)))
# decomposition
st=[s for s in nz_all if s[2][1] in STK]; ob=[s for s in nz_all if s[2][1] in OBJ]
print('  of the %d: stack %d (in-claim %d) + object %d (in-claim %d)'
      %(len(nz_all),len(st),hit(st,claim),len(ob),hit(ob,claim)))
# marginal-matched null for object-only D!=0
rnd=random.Random(250); Ds=[s[2][2] for s in ob]; acc=0; bst=0
for t in range(400):
    sh=Ds[:]; rnd.shuffle(sh)
    h=sum(1 for s,d in zip(ob,sh) if d in claim[s[1]]); acc+=h; bst=max(bst,h)
mu=acc/400.0
import math
p=mu/len(ob); z=(hit(ob,claim)-mu)/math.sqrt(len(ob)*p*(1-p))
print('\nOBJECT D!=0: observed %d (%.2f%%) ; marginal-matched null mean %.1f (%.2f%%) max %d ; z=%.1f'
      %(hit(ob,claim),100.0*hit(ob,claim)/len(ob),mu,100.0*mu/len(ob),bst,z))
# same for the stacked set (what the auditor used)
Ds=[s[2][2] for s in nz_all]; acc=0; bst=0
for t in range(400):
    sh=Ds[:]; rnd.shuffle(sh)
    h=sum(1 for s,d in zip(nz_all,sh) if d in claim[s[1]]); acc+=h; bst=max(bst,h)
mu2=acc/400.0; p2=mu2/len(nz_all); z2=(hit(nz_all,claim)-mu2)/math.sqrt(len(nz_all)*p2*(1-p2))
print('ALL   D!=0: observed %d (%.2f%%) ; null mean %.1f (%.2f%%) ; z=%.1f  <- auditor used this set'
      %(hit(nz_all,claim),100.0*hit(nz_all,claim)/len(nz_all),mu2,100.0*mu2/len(nz_all),z2))
json.dump(dict(all_n=len(allsub),all_nz=len(nz_all),all_nz_hit=hit(nz_all,claim),
  obj_nz=len(ob),obj_nz_hit=hit(ob,claim),stk_nz=len(st),stk_nz_hit=hit(st,claim),
  null_obj=mu, null_all=mu2, z_obj=z, z_all=z2),open('auditnum.json','w'))
print('wrote auditnum.json')
